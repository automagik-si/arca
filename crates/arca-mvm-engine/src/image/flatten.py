"""Merge OCI changesets without extracting guest files onto the host."""
import copy
import posixpath
import sys
import tarfile


def path(name):
    parts = name.split("/")
    if name.startswith("/") or ".." in parts:
        raise ValueError("invalid OCI archive path")
    return "/".join(part for part in parts if part and part != ".")


def directory(name):
    member = tarfile.TarInfo(name)
    member.type = tarfile.DIRTYPE
    member.mode = 0o755
    return (member, None)


def remove(tree, name):
    member, _ = tree.pop(name)
    if member.isdir():
        prefix = name + "/"
        for entry in list(tree):
            if entry.startswith(prefix):
                del tree[entry]


def ensure_parents(tree, name):
    parent, _, _ = name.rpartition("/")
    if parent == name:
        return
    if parent not in tree:
        ensure_parents(tree, parent)
        tree[parent] = directory(parent)
    if not tree[parent][0].isdir():
        raise ValueError("OCI layer traverses a non-directory parent")


def apply_layer(tree, name):
    with tarfile.open(name, "r:") as layer:
        members = [(path(member.name), member) for member in layer]
    # OCI whiteouts hide lower layers only, even when a marker comes last.
    removed = set()
    opaque = set()
    for entry, member in members:
        parent, _, leaf = entry.rpartition("/")
        if not leaf.startswith(".wh."):
            continue
        if not member.isfile() or member.size or leaf in (".wh.", ".wh..", ".wh..."):
            raise ValueError("invalid OCI whiteout")
        if leaf == ".wh..wh..opq":
            opaque.add(parent)
        else:
            removed.add(posixpath.join(parent, leaf[4:]))
    if removed or opaque:
        for entry in list(tree):
            ancestor = entry
            while ancestor:
                parent = ancestor.rpartition("/")[0]
                if ancestor in removed or parent in opaque:
                    del tree[entry]
                    break
                ancestor = parent

    for entry, member in members:
        if entry.rpartition("/")[2].startswith(".wh."):
            continue
        if not entry and not member.isdir():
            raise ValueError("OCI archive root is not a directory")
        ensure_parents(tree, entry)
        # A hardlink keeps the target inode even if a later layer hides its original name.
        if member.islnk():
            target = tree.get(path(member.linkname))
            if target is None or not target[0].isfile():
                raise ValueError("OCI hardlink target is not a file")
        else:
            if member.sparse is not None:
                raise ValueError("OCI sparse tar entries are unsupported")
            target = (member, name)
        if entry in tree and not (tree[entry][0].isdir() and member.isdir()):
            remove(tree, entry)
        tree[entry] = target


def write_tree(tree, output):
    seen = {}
    # Insertion order is stable and puts implicit parents ahead of their children.
    with tarfile.open(output, "w", format=tarfile.PAX_FORMAT) as tar:
        archive = None
        active = None
        try:
            for name, (member, source) in tree.items():
                entry = copy.copy(member)
                entry.name = name or "."
                entry.mtime = 0
                entry.pax_headers = {
                    key: value for key, value in member.pax_headers.items()
                    if key not in ("path", "linkpath", "mtime", "atime", "ctime", "size")
                }
                if not entry.isfile():
                    tar.addfile(entry)
                elif id(member) in seen:
                    entry.type = tarfile.LNKTYPE
                    entry.linkname = seen[id(member)]
                    entry.size = 0
                    tar.addfile(entry)
                else:
                    seen[id(member)] = entry.name
                    if active != source:
                        if archive is not None:
                            archive.close()
                        archive = open(source, "rb")
                        active = source
                    archive.seek(member.offset_data)
                    tar.addfile(entry, archive)
        finally:
            if archive is not None:
                archive.close()


tree = {"": directory("")}
for layer in sys.argv[2:]:
    apply_layer(tree, layer)
write_tree(tree, sys.argv[1])
