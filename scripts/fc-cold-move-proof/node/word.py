"""Hold the root helper between the word in the ownership marker and the mark: word.py ID.

The helper writes both files in one step, so its command cannot be held there from outside. But it opens
ID.tmp for each of them, and the kernel asks this process before it lets that happen (fanotify). The answer
to the second one never comes. Then ID holds the word and ID.moved is not there, and held/ID.word says so.
Everything else that is opened in the folder goes on.
"""
import ctypes, os, pathlib, struct, sys

FOLDER, HELD = "/var/lib/arca-engine/jails/arca-workspace-disks", pathlib.Path("/run/proof/held")
ASK, ADD, OPEN_PERM, ON_CHILD, ALLOW = 0x4, 0x1, 0x10000, 0x08000000, 1
EVENT, ANSWER = struct.Struct("=IBBHQii"), struct.Struct("=iI")

libc = ctypes.CDLL(None, use_errno=True)


def done(result):
    if result < 0:
        raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))
    return result


def between(guest):
    """The word is there and the mark is not. Nothing is opened to see it, because this process would wait for itself."""
    try:
        return os.stat(f"{FOLDER}/{guest}").st_size == len("moved") and not os.path.lexists(f"{FOLDER}/{guest}.moved")
    except FileNotFoundError:
        return False


guest = sys.argv[1]
events = done(libc.fanotify_init(ASK, os.O_RDONLY | os.O_LARGEFILE))
done(libc.fanotify_mark(events, ADD, ctypes.c_uint64(OPEN_PERM | ON_CHILD), -100, FOLDER.encode()))
(HELD / f"{guest}.watched").touch()
while True:
    data = os.read(events, 4096)
    while data:
        size, _, _, _, _, file, _ = EVENT.unpack_from(data)
        data = data[size:]
        if os.path.basename(os.readlink(f"/proc/self/fd/{file}")) == f"{guest}.tmp" and between(guest):
            (HELD / f"{guest}.word").touch()
        else:
            os.write(events, ANSWER.pack(file, ALLOW))
        os.close(file)
