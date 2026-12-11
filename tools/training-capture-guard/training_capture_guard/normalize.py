"""tc-norm-v1 views, offset maps, and cluster-aligned prompt windows."""

from bisect import bisect_left, bisect_right
from unicodedata import category, normalize

from . import Rejected

VIEWS = ("cf_space", "cf_strip")
MARKS = {"Mn", "Mc", "Me"}
CHUNK, OVERLAP, SNAP = 2048, 256, 128


def clusters(text, breaks=()):
    boundaries = [i for i, char in enumerate(text) if category(char) not in MARKS]
    boundaries = sorted({0, len(text), *breaks, *boundaries})
    if any(end - start > 32 for start, end in zip(boundaries, boundaries[1:])):
        raise Rejected("cluster_too_long")
    return boundaries


def _fold(text):
    return "".join(char for char in normalize("NFKD", text) if category(char) not in ("Mn", "Me"))


def norm(text, view, breaks=()):
    """Return folded text and the original half-open interval of every code point."""
    boundaries = clusters(text, breaks)
    output, starts, ends = [], [], []
    region = set(breaks)
    first_output, leading = 0, None
    for start, end in zip(boundaries, boundaries[1:]):
        if start in region:
            first_output, leading = len(output), None
        cluster = text[start:end]
        folded = _fold(_fold(cluster).casefold())
        if category(cluster[0]) == "Cf":
            folded = " " if view == "cf_space" else ""
        if not folded:
            if len(output) > first_output:
                ends[-1] = end
            elif leading is None:
                leading = start
        elif folded.isspace() and len(output) > first_output and output[-1] == " ":
            ends[-1] = end
        else:
            folded = " " if folded.isspace() else folded
            output.extend(folded)
            starts.extend([start if leading is None else leading] * len(folded))
            ends.extend([end] * len(folded))
            leading = None
    return "".join(output), starts, ends


def rebase(breaks, start, end):
    return tuple(offset - start for offset in breaks if start < offset < end)


def neutralize(text):
    return text.replace("<", "＜")


def chunk_ranges(text, boundaries):
    start = 0
    while start < len(text):
        end = min(start + CHUNK, len(text))
        if end < len(text):
            end = next((i for i in range(end, end - SNAP, -1) if text[i - 1].isspace()), end)
            end = boundaries[bisect_right(boundaries, end) - 1]
        yield start, end
        if end == len(text):
            break
        start = boundaries[bisect_right(boundaries, end - OVERLAP) - 1]


def retry_ranges(start, end, boundaries):
    middle = boundaries[bisect_right(boundaries, (start + end) // 2) - 1]
    left_end = boundaries[bisect_left(boundaries, min(end, middle + OVERLAP // 2))]
    right_start = boundaries[bisect_right(boundaries, max(start, middle - OVERLAP // 2)) - 1]
    if not start < right_start <= left_end < end or left_end - right_start < OVERLAP:
        raise Rejected("chunk_unsplittable")
    return (start, left_end), (right_start, end)
