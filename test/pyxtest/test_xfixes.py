# SPDX-License-Identifier: MIT
#
# Regression tests for the XFIXES extension.

import pytest
from proto import xfixes
from xclient import Extension, X11Reply


class Regions:
    """Creates, expands and reads back server regions."""

    def __init__(self, conn, opcode):
        self.conn = conn
        self.opcode = opcode

    def create(self, rects):
        region = self.conn.alloc_id()
        self.conn.send_request(
            xfixes.CreateRegionRequest(self.opcode, region, rects)
        )
        return region

    def expand(self, source, destination, **sides):
        self.conn.send_request(
            xfixes.ExpandRegionRequest(self.opcode, source, destination, **sides)
        )

    def fetch(self, region):
        self.conn.send_request(xfixes.FetchRegionRequest(self.opcode, region))
        resp = self.conn.recv_response(timeout=30.0)
        assert isinstance(resp, X11Reply), f"Expected a reply, got {resp}"
        return xfixes.parse_fetch_region(resp.data)


@pytest.fixture
def regions(xclient):
    """Provide a region helper with XFIXES initialized."""
    ext = xclient.query_extension(Extension.XFIXES)
    if not ext:
        pytest.skip("XFIXES extension not available")
    xclient.send_request(xfixes.QueryVersionRequest(opcode=ext.opcode))
    xclient.recv_response(timeout=5.0)
    return Regions(xclient, ext.opcode)


def banded(rects, left, right, top, bottom):
    """The y-x banded region an expand must give, from a plain pixel set."""
    pixels = {
        (px, py)
        for x, y, w, h in rects
        for px in range(x - left, x + w + right)
        for py in range(y - top, y + h + bottom)
    }
    rows = {}
    for x, y in sorted(pixels):
        spans = rows.setdefault(y, [])
        if spans and spans[-1][1] == x:
            spans[-1][1] = x + 1
        else:
            spans.append([x, x + 1])
    bands = []
    for y in sorted(rows):
        if bands and bands[-1][1] == y and bands[-1][2] == rows[y]:
            bands[-1][1] = y + 1
        else:
            bands.append([y, y + 1, rows[y]])
    return [
        (x1, y1, x2 - x1, y2 - y1) for y1, y2, spans in bands for x1, x2 in spans
    ]


class TestXFixesExpandRegion:
    """The grown sides wrapped in 16 bits and gave inverted boxes."""

    @pytest.mark.parametrize(
        "sides, expected",
        [
            # x2 = 100 + 32767 wrapped to -32669
            ({"right": 0x7FFF}, (10, 10, 32757, 90)),
            ({"bottom": 0x7FFF}, (10, 10, 90, 32757)),
            # x1 = 10 - 65535 wrapped to 11
            ({"left": 0xFFFF}, (-32768, 10, 32868, 90)),
            ({"top": 0xFFFF}, (10, -32768, 90, 32868)),
            (
                {"left": 0xFFFF, "right": 0xFFFF, "top": 0xFFFF, "bottom": 0xFFFF},
                (-32768, -32768, 65535, 65535),
            ),
        ],
    )
    def test_expand_clamps_to_coordinate_range(
        self, xserver, regions, sides, expected
    ):
        # One box, and a hollow frame whose hole every growth fills
        frame = [(10, 10, 90, 10), (10, 20, 10, 70), (90, 20, 10, 70), (10, 90, 90, 10)]
        for rects in ([(10, 10, 90, 90)], frame):
            destination = regions.create([])
            regions.expand(regions.create(rects), destination, **sides)
            extents, boxes = regions.fetch(destination)
            assert boxes == [expected]
            assert extents == expected
        assert xserver.is_alive, "Server crashed"

    @pytest.mark.parametrize("grow", [(0, 0, 0, 0), (1, 0, 0, 2), (3, 2, 1, 4)])
    def test_expand_grid(self, xserver, regions, grow):
        """Apart, touching and overlapping boxes give the exact region."""
        rects = [
            (4 * i - 20, 5 * j - 20, 1 + (i + j) % 3, 1 + i % 4)
            for j in range(16)
            for i in range(16)
        ]
        sides = dict(zip(("left", "right", "top", "bottom"), grow))
        source, destination = regions.create(rects), regions.create([])
        expected = banded(rects, *grow)

        regions.expand(source, destination, **sides)
        assert regions.fetch(destination)[1] == expected

        # source and destination may be the same region
        regions.expand(source, source, **sides)
        assert regions.fetch(source)[1] == expected
        assert xserver.is_alive, "Server crashed"
