# SPDX-License-Identifier: MIT
#
# XFIXES extension protocol request builders

import struct
from dataclasses import dataclass, field

# XFIXES minor opcodes
XFixesQueryVersion = 0
XFixesCreateRegion = 5
XFixesUnionRegion = 13
XFixesFetchRegion = 19
XFixesExpandRegion = 28
XFixesCreatePointerBarrier = 31


@dataclass
class QueryVersionRequest:
    """XFixesQueryVersion request."""

    opcode: int
    major: int = 5
    minor: int = 0

    def to_bytes(self, byte_order: str = "<") -> bytes:
        return struct.pack(
            f"{byte_order}BBHII",
            self.opcode,
            XFixesQueryVersion,
            3,
            self.major,
            self.minor,
        )


@dataclass
class CreateRegionRequest:
    """XFixesCreateRegion request; rects are (x, y, width, height)."""

    opcode: int
    region: int
    rects: list[tuple[int, int, int, int]] = field(default_factory=list)

    def to_bytes(self, byte_order: str = "<") -> bytes:
        return struct.pack(
            f"{byte_order}BBHI",
            self.opcode,
            XFixesCreateRegion,
            2 + 2 * len(self.rects),
            self.region,
        ) + b"".join(struct.pack(f"{byte_order}hhHH", *r) for r in self.rects)


@dataclass
class UnionRegionRequest:
    """XFixesUnionRegion request."""

    opcode: int
    source1: int
    source2: int
    destination: int

    def to_bytes(self, byte_order: str = "<") -> bytes:
        return struct.pack(
            f"{byte_order}BBHIII",
            self.opcode,
            XFixesUnionRegion,
            4,
            self.source1,
            self.source2,
            self.destination,
        )


@dataclass
class ExpandRegionRequest:
    """XFixesExpandRegion request."""

    opcode: int
    source: int
    destination: int
    left: int = 0
    right: int = 0
    top: int = 0
    bottom: int = 0

    def to_bytes(self, byte_order: str = "<") -> bytes:
        return struct.pack(
            f"{byte_order}BBHIIHHHH",
            self.opcode,
            XFixesExpandRegion,
            5,
            self.source,
            self.destination,
            self.left,
            self.right,
            self.top,
            self.bottom,
        )


@dataclass
class FetchRegionRequest:
    """XFixesFetchRegion request."""

    opcode: int
    region: int

    def to_bytes(self, byte_order: str = "<") -> bytes:
        return struct.pack(
            f"{byte_order}BBHI", self.opcode, XFixesFetchRegion, 2, self.region
        )


def parse_fetch_region(data: bytes, byte_order: str = "<"):
    """Return (extents, rects) of a FetchRegion reply, as (x, y, w, h)."""
    extents = struct.unpack_from(f"{byte_order}hhHH", data, 8)
    rects = [
        struct.unpack_from(f"{byte_order}hhHH", data, offset)
        for offset in range(32, len(data), 8)
    ]
    return extents, rects


@dataclass
class CreatePointerBarrierRequest:
    """XFixesCreatePointerBarrier request (a vertical barrier by default)."""

    opcode: int
    barrier: int
    window: int
    devices: list[int]
    x1: int = 100
    y1: int = 0
    x2: int = 100
    y2: int = 200

    def to_bytes(self, byte_order: str = "<") -> bytes:
        ids = struct.pack(f"{byte_order}{len(self.devices)}H", *self.devices)
        ids += b"\0" * (-len(ids) % 4)
        return struct.pack(
            f"{byte_order}BBHIIHHHHIHH",
            self.opcode,
            XFixesCreatePointerBarrier,
            7 + len(ids) // 4,
            self.barrier,
            self.window,
            self.x1,
            self.y1,
            self.x2,
            self.y2,
            0,  # directions
            0,  # pad
            len(self.devices),
        ) + ids
