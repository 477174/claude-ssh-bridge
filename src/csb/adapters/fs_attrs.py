"""Linux inode flags via FS_IOC_{GET,SET}FLAGS ioctl (no subprocess). Used to seal audit segments (`chattr +a`)."""
from __future__ import annotations

import errno
import fcntl
import os
import struct
from pathlib import Path

FS_IOC_GETFLAGS = 0x80086601
FS_IOC_SETFLAGS = 0x40086602
FS_APPEND_FL = 0x20
_UNSUPPORTED = {errno.ENOTTY, errno.EOPNOTSUPP, errno.EINVAL, errno.ENOSYS}


def _open(path: Path) -> int:
    return os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)


def _get(fd: int) -> int:
    buf = bytearray(8)
    fcntl.ioctl(fd, FS_IOC_GETFLAGS, buf, True)
    return int(struct.unpack_from("=i", buf)[0])


def is_append_only(path: Path) -> bool | None:
    """True/False, or None when the filesystem does not support inode flags."""
    fd = _open(path)
    try:
        return bool(_get(fd) & FS_APPEND_FL)
    except OSError as e:
        if e.errno in _UNSUPPORTED:
            return None
        raise
    finally:
        os.close(fd)


def set_append_only(path: Path, on: bool = True) -> bool | None:
    """Idempotent. Needs CAP_LINUX_IMMUTABLE (PermissionError otherwise). Returns the resulting state, None if unsupported."""
    fd = _open(path)
    try:
        flags = _get(fd)
        new = (flags | FS_APPEND_FL) if on else (flags & ~FS_APPEND_FL)
        if new != flags:
            fcntl.ioctl(fd, FS_IOC_SETFLAGS, struct.pack("=i4x", new))
        return on
    except OSError as e:
        if e.errno in _UNSUPPORTED:
            return None
        raise
    finally:
        os.close(fd)
