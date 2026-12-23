# SPDX-License-Identifier: MIT
#
# Security tests for XI/XI2 (XInput) extension vulnerabilities.

import struct

import pytest
from proto import x11, xi
from xclient import Extension, RawX11Connection, X11Error, X11Reply


@pytest.fixture
def xi_xclient(xclient):
    """Provide an xclient with XI2 initialized."""
    ext = xclient.query_extension(Extension.XI)
    if not ext:
        pytest.skip("XInput extension not available")

    req = xi.XIQueryVersionRequest(opcode=ext.opcode)
    xclient.send_request(req)
    xclient.recv_response(timeout=5.0)
    return xclient


@pytest.fixture
def xi_xclient_swapped(xclient_swapped):
    """Provide a byte-swapped xclient with XI2 initialized."""
    ext = xclient_swapped.query_extension(Extension.XI)
    if not ext:
        pytest.skip("XInput extension not available")

    req = xi.XIQueryVersionRequest(opcode=ext.opcode)
    xclient_swapped.send_request(req)
    xclient_swapped.recv_response(timeout=5.0)
    return xclient_swapped


class TestXIPassiveGrab:
    """Tests for XIPassiveGrabDevice/UngrabDevice vulnerabilities."""

    def test_passive_grab_detail_above_255(self, xserver, xi_xclient):
        """
        CVE-2022-46341 / ZDI-CAN-19381: OOB write via oversized detail
        in XIPassiveGrabDevice.

        The ``detail`` field is 32 bits on the wire but the server's
        grab mask arrays are only 256 bits wide.  A detail > 255
        causes an OOB array access in the grab handling code.

        The fix pretends that details > 255 are already grabbed,
        returning a reply with XIAlreadyGrabbed status for every
        requested modifier.

        Fixed in commit 51eb63b0ee15 ("Xi: disallow passive grabs with a
        detail > 255").
        """
        opcode = xi_xclient.query_extension(Extension.XI).opcode

        wid = xi_xclient.create_window()

        req = xi.XIPassiveGrabDeviceRequest(
            opcode=opcode,
            grab_window=wid,
            detail=256,  # OOB: valid range is 0-255
            grab_type=xi.XIGrabtypeButton,
        )
        xi_xclient.send_request(req)
        resp = xi_xclient.recv_response(timeout=2.0)

        assert xserver.is_alive, (
            "Server crashed - OOB in XIPassiveGrabDevice (CVE-2022-46341)"
        )
        # The server returns a normal reply with every modifier marked
        # as XIAlreadyGrabbed.
        assert isinstance(resp, X11Reply), f"Expected a reply, got {resp}"
        num_modifiers = struct.unpack_from("<H", resp.data, 8)[0]
        assert num_modifiers > 0, "Expected at least one failed modifier"
        for i in range(num_modifiers):
            status = resp.data[32 + i * 8 + 4]
            assert status == xi.XIAlreadyGrabbed, (
                f"Modifier {i}: expected XIAlreadyGrabbed ({xi.XIAlreadyGrabbed}), "
                f"got status {status}"
            )

    def test_passive_ungrab_detail_oob_write(self, xserver, xi_xclient):
        """
        CVE-2022-46341 / ZDI-CAN-19381: OOB write in
        ProcXIPassiveUngrabDevice via oversized detail value.

        The ``detail`` field is 32 bits on the wire but
        DeleteDetailFromMask() uses it to index into a 256-bit
        (8 x CARD32) mask array.  A detail > 255 writes past the end
        of the allocated mask, corrupting heap memory.

        The fix rejects detail > 255 early, returning BadValue.

        Fixed in commit 51eb63b0ee15 ("Xi: disallow passive grabs with a
        detail > 255").
        """
        opcode = xi_xclient.query_extension(Extension.XI).opcode

        wid = xi_xclient.create_window()

        req = xi.XIPassiveUngrabDeviceRequest(
            opcode=opcode,
            grab_window=wid,
            detail=256,  # OOB: valid range is 0-255
            grab_type=xi.XIGrabtypeButton,
        )
        xi_xclient.send_request(req)
        resp = xi_xclient.recv_response(timeout=2.0)

        assert xserver.is_alive, (
            "Server crashed - OOB write in XIPassiveUngrabDevice (CVE-2022-46341)"
        )
        # The fix returns BadValue (error code 2)
        assert isinstance(resp, X11Error), f"Expected an error reply, got {resp}"
        assert resp.error_code == x11.BadValue, (
            f"Expected BadValue ({x11.BadValue}), got error code {resp.error_code}"
        )


class TestXIChangeProperty:
    """Tests for XIChangeProperty vulnerabilities."""

    def test_num_items_overflow_truncation(self, xserver, xi_xclient):
        """
        CVE-2022-46344 / ZDI-CAN-19405: Integer truncation in
        ProcXIChangeProperty length check.

        ``totalSize = num_items * (format / 8)`` was computed as a 32-bit
        int. With format=32 and num_items=0x40000000, the multiplication
        overflows to 0, passing the REQUEST_FIXED_SIZE check. The server
        would then read num_items elements from beyond the request buffer.

        The fix changed totalSize from ``int`` to ``uint64_t``.

        Fixed in commit 8f454b793e1f ("Xi: avoid integer truncation in
        length check of ProcXIChangeProperty").
        """
        opcode = xi_xclient.query_extension(Extension.XI).opcode

        prop_atom = xi_xclient.intern_atom("_TEST_OVERFLOW")
        type_atom = xi_xclient.intern_atom("INTEGER")

        # format=32 (4 bytes per item), num_items=0x40000000
        # totalSize as int32: 0x40000000 * 4 = 0x100000000 → truncates to 0
        # totalSize as uint64: 0x100000000 → fails REQUEST_FIXED_SIZE
        req = xi.XIChangePropertyRequest(
            opcode=opcode,
            deviceid=xi.VirtualCorePointer,
            property_atom=prop_atom,
            type_atom=type_atom,
            format=32,
            mode=xi.PropModeReplace,
            num_items=0x40000000,
            data=b"",  # no actual data
        )
        xi_xclient.send_request(req)
        resp = xi_xclient.recv_response(timeout=2.0)

        assert xserver.is_alive, (
            "Server crashed - integer truncation in XIChangeProperty (CVE-2022-46344)"
        )
        # The server should reject with BadLength (16).  Without the fix
        # the truncated totalSize (0) passes REQUEST_FIXED_SIZE and the
        # server tries to allocate 4 GB, failing with BadAlloc (11)
        # instead.
        assert isinstance(resp, X11Error), f"Expected an error, got {resp}"
        assert resp.error_code == x11.BadLength, (
            f"Expected BadLength ({x11.BadLength}), got error code {resp.error_code} - "
            f"integer truncation not caught by length check"
        )

    def test_prepend_property_size_and_offset(self, xserver, xi_xclient):
        """
        CVE-2023-5367 / ZDI-CAN-22153: Incorrect size and offset
        calculation when prepending to XI device properties.

        Two bugs in XIChangeDeviceProperty (and the identical RandR code):
        1. new_value.size was set to ``len`` instead of ``total_len``
           (new + existing), so the property lost the old data's size.
        2. The old_data offset for PropModePrepend used
           ``prop_value->size`` instead of ``len``, placing old data at
           the wrong position and writing out of bounds.

        This test sets a property, then prepends to it and reads back
        the result. On a fixed server, the property contains all values
        in the correct order.

        Fixed in commit 541ab2ecd41d ("Xi/randr: fix handling of
        PropModeAppend/Prepend").
        """
        opcode = xi_xclient.query_extension(Extension.XI).opcode

        prop_atom = xi_xclient.intern_atom("_TEST_PREPEND")
        type_atom = xi_xclient.intern_atom("INTEGER")

        # Step 1: Set initial property with values [10, 20, 30]
        initial_data = struct.pack("<III", 10, 20, 30)
        req = xi.XIChangePropertyRequest(
            opcode=opcode,
            deviceid=xi.VirtualCorePointer,
            property_atom=prop_atom,
            type_atom=type_atom,
            format=32,
            mode=xi.PropModeReplace,
            data=initial_data,
        )
        xi_xclient.send_request(req)
        xi_xclient.flush_responses(timeout=0.5)

        # Step 2: Prepend values [1, 2]
        prepend_data = struct.pack("<II", 1, 2)
        req = xi.XIChangePropertyRequest(
            opcode=opcode,
            deviceid=xi.VirtualCorePointer,
            property_atom=prop_atom,
            type_atom=type_atom,
            format=32,
            mode=xi.PropModePrepend,
            data=prepend_data,
        )
        xi_xclient.send_request(req)
        xi_xclient.flush_responses(timeout=0.5)

        assert xserver.is_alive, (
            "Server crashed - OOB write in XIChangeProperty prepend (CVE-2023-5367)"
        )

        # Step 3: Read back and verify
        req = xi.XIGetPropertyRequest(
            opcode=opcode,
            deviceid=xi.VirtualCorePointer,
            property_atom=prop_atom,
            type_atom=type_atom,
        )
        xi_xclient.send_request(req)
        resp = xi_xclient.recv_response(timeout=2.0)

        assert isinstance(resp, X11Reply), f"Expected a reply, got {resp}"
        num_items = struct.unpack_from("<I", resp.data, 16)[0]
        assert num_items == 5, (
            f"Expected 5 items (2 prepended + 3 original), got {num_items}"
        )

        values = struct.unpack_from(f"<{num_items}I", resp.data, 32)
        assert values == (1, 2, 10, 20, 30), (
            f"Expected (1, 2, 10, 20, 30), got {values}"
        )

    @pytest.mark.swapped_client
    @pytest.mark.parametrize(
        "change_cls,get_cls",
        [
            (xi.XIChangePropertyRequest, xi.XIGetPropertyRequest),
            (xi.XChangeDevicePropertyRequest, xi.XGetDevicePropertyRequest),
        ],
        ids=["xi2", "xi1"],
    )
    def test_change_property_data_format32_swapped(
        self, xserver, xi_xclient_swapped, change_cls, get_cls
    ):
        """
        SProcXIChangeProperty and SProcXChangeDeviceProperty did not
        byte-swap the property data payload for format=32 properties.

        Set a format=32 property from a byte-swapped client with known
        values, then read it back. Without the fix, the stored values
        have the wrong byte order, causing a round-trip mismatch.

        Fixed in commit 243ef9bc2 ("Xi: Swap property data in
        SProcXChangeDeviceProperty/SProcXIChangeProperty").
        """
        conn = xi_xclient_swapped
        ext = conn.query_extension(Extension.XI)

        prop_atom = conn.intern_atom("_TEST_SWAP_FORMAT32")
        type_atom = conn.intern_atom("INTEGER")

        test_values = [0x12345678, 0xDEADBEEF, 42]
        data = b""
        for v in test_values:
            data += struct.pack(">I", v)

        req = change_cls(
            opcode=ext.opcode,
            deviceid=xi.VirtualCorePointer,
            property_atom=prop_atom,
            type_atom=type_atom,
            format=32,
            mode=xi.PropModeReplace,
            data=data,
        )
        conn.send_request(req)
        conn.flush_responses(timeout=0.5)

        assert xserver.is_alive, "Server crashed during ChangeProperty"

        req = get_cls(
            opcode=ext.opcode,
            deviceid=xi.VirtualCorePointer,
            property_atom=prop_atom,
            type_atom=type_atom,
        )
        conn.send_request(req)
        resp = conn.recv_response(timeout=2.0)

        assert isinstance(resp, X11Reply), f"Expected a reply, got {resp}"

        # Both XI1 and XI2 GetProperty replies share the same layout
        # for the fields we care about:
        #   bytes 16-19: num_items (CARD32)
        #   byte 20:     format   (CARD8)
        #   bytes 32+:   property data
        num_items = struct.unpack_from(">I", resp.data, 16)[0]
        fmt = resp.data[20]
        assert num_items == len(test_values), (
            f"Expected {len(test_values)} items, got {num_items}"
        )
        assert fmt == 32, f"Expected format 32, got {fmt}"

        values = struct.unpack_from(f">{num_items}I", resp.data, 32)
        assert values == tuple(test_values), (
            f"Property data round-trip failed: expected "
            f"{[hex(v) for v in test_values]}, got "
            f"{[hex(v) for v in values]} - property data not byte-swapped "
            f"in SProc handler for {change_cls.__name__}"
        )


class TestXIChangeDeviceControl:
    @pytest.mark.swapped_client
    @pytest.mark.xorg_only
    def test_change_device_control_resolution_values_swapped(
        self, xserver, xclient_swapped
    ):
        """
        SProcXChangeDeviceControl did not byte-swap the resolution
        values array for DEVICE_RESOLUTION.

        Send a ChangeDeviceControl/DEVICE_RESOLUTION with a resolution
        value that is valid in native byte order but out-of-range when
        byte-reversed (e.g. 1000 = 0x000003E8 → 0xE8030000 reversed).

        Without the fix: the garbled value exceeds max_resolution →
        BadValue error.
        With the fix: the correct value is in range → success reply
        (or BadMatch if the device doesn't support it, but not BadValue).

        Fixed in commit e24bd73e9d6f ("Xi: add missing byte-swap of
        resolution values in SProcXChangeDeviceControl").
        """
        conn = xclient_swapped

        ext = conn.query_extension(Extension.XI)
        if not ext:
            pytest.skip("XInput extension not available")

        req = xi.XIQueryVersionRequest(opcode=ext.opcode)
        conn.send_request(req)
        conn.recv_response(timeout=5.0)

        ctl = xi.DeviceResolutionCtl(
            first_valuator=0,
            num_valuators=1,
            resolutions=[1000],
        )
        ctl_bytes = ctl.to_bytes(">")

        req = xi.XChangeDeviceControlRequest(
            opcode=ext.opcode,
            control=xi.DEVICE_RESOLUTION,
            deviceid=xi.VirtualCorePointer,
            control_data=ctl_bytes,
        )
        conn.send_request(req)
        resp = conn.recv_response(timeout=2.0)

        assert xserver.is_alive, "Server crashed"

        # Without the fix: BadValue (error code 2) because the
        # byte-reversed resolution 0xE8030000 exceeds max_resolution.
        # With the fix: either a reply (success) or BadMatch (device
        # doesn't support resolution control), but NOT BadValue.
        if isinstance(resp, X11Error):
            assert resp.error_code != x11.BadValue, (
                "ChangeDeviceControl returned BadValue - "
                "resolution values not byte-swapped"
            )

    @pytest.mark.swapped_client
    def test_change_device_control_resolution_unbounded_swap(
        self, xserver, xi_xclient_swapped
    ):
        """Unbounded SwapLongs of DEVICE_RESOLUTION valuators."""
        conn = xi_xclient_swapped
        opcode = conn.query_extension(Extension.XI).opcode
        bo = conn._byte_order

        ctl = xi.DeviceResolutionCtl(
            first_valuator=0,
            num_valuators=255,
            resolutions=[],
        )
        bad = xi.XChangeDeviceControlRequest(
            opcode=opcode,
            control=xi.DEVICE_RESOLUTION,
            deviceid=xi.VirtualCorePointer,
            control_data=ctl.to_bytes(bo),
        )
        canary = x11.InternAtomRequest(name="_TEST_CDC_UNBOUNDED_SWAP")

        conn.send_request(bad.to_bytes(bo) + canary.to_bytes(bo))
        conn.seq += 1

        resp_bad = conn.recv_response(timeout=2.0)
        resp_canary = conn.recv_response(timeout=2.0)

        assert xserver.is_alive, "Server crashed"
        assert isinstance(resp_bad, X11Error), f"Expected error, got {resp_bad}"
        assert resp_bad.error_code == x11.BadLength, (
            f"Expected BadLength (16), got {resp_bad.error_code}"
        )
        assert isinstance(resp_canary, X11Reply), (
            f"InternAtom canary corrupted, got {resp_canary}"
        )
        atom = struct.unpack_from(f"{bo}I", resp_canary.data, 8)[0]
        assert atom != 0, "InternAtom canary returned None atom"


class TestXIChangeCursor:
    def test_change_cursor_null_window(self, xserver, xi_xclient):
        """
        XIChangeCursor dereferences pWin even if it's not set
        """
        opcode = xi_xclient.query_extension(Extension.XI).opcode
        req = xi.XIChangeCursorRequest(
            opcode=opcode,
            window=0,
            cursor=0,
            deviceid=xi.VirtualCorePointer,
        )
        xi_xclient.send_request(req)
        resp = xi_xclient.recv_response(timeout=5.0)

        assert xserver.is_alive, "Server crashed"

        # Without the fix: SegFault on a NULL WindowPtr
        # With the fix: BadWindow
        assert isinstance(resp, X11Error), f"Expected an error, got {resp}"
        assert resp.error_code == x11.BadWindow, (
            "ChangeCursor didn't return BadWindow for Window 0"
        )


class TestXIDevicePropertyNotifySwap:
    """Regression test for a missing byte-swap handler for
    DevicePropertyNotify events."""

    def test_device_property_notify_swapped_client(
        self, xserver, xi_xclient_swapped
    ):
        """
        A byte-swapped (opposite-endian) client that selects
        DevicePropertyNotify events and then triggers a device-property
        change crashes the whole server.

        When XInput initializes, it installs SEventIDispatch as the
        byte-swap handler for every device event *except*
        DevicePropertyNotify.  That slot keeps its default of
        NotImplemented(), whose body is FatalError("Not implemented").

        So when a swapped client has DevicePropertyNotifyMask selected
        and a device property changes, WriteEventsToClient() looks up
        EventSwapVector[DevicePropertyNotify], calls NotImplemented(),
        and the server aborts -- a denial of service any swapped client
        can trigger against every session on the server.

        Fixed by wiring EventSwapVector[DevicePropertyNotify] to
        SEventIDispatch in XInputExtensionInit() (Xext/xinput/extinit.c),
        matching IResetProc() and the SEventIDispatch dispatch table.
        """
        c = xi_xclient_swapped
        ext = c.query_extension(Extension.XI)
        opcode = ext.opcode

        # DevicePropertyNotify event type code, and the XEventClass that
        # selects it for the virtual core keyboard (always present).
        prop_notify_type = (
            ext.first_event + xi.DevicePropertyNotify_offset
        ) & 0xFF
        event_class = (xi.VirtualCoreKeyboard << 8) | prop_notify_type

        c.send_request(
            xi.XSelectExtensionEventRequest(
                opcode=opcode,
                window=c.root_window,
                event_classes=[event_class],
            )
        )

        # Create/modify a device property so the server emits
        # DevicePropertyNotify to the selecting (swapped) client.
        prop = c.intern_atom("XLIBRE_TEST_DEVPROP")
        XA_INTEGER = 19
        c.send_request(
            xi.XChangeDevicePropertyRequest(
                opcode=opcode,
                deviceid=xi.VirtualCoreKeyboard,
                property_atom=prop,
                type_atom=XA_INTEGER,
                format=32,
                data=struct.pack(">I", 1),
            )
        )

        # Check for the event itself, not xserver.is_alive: when the server
        # dies the socket closes before Xvfb has exited, so is_alive can
        # still be true here.
        events = [
            r
            for r in c.flush_responses(timeout=1.0)
            if r.response_type & 0x7F == prop_notify_type
        ]
        assert events, (
            "No DevicePropertyNotify received; server likely crashed "
            "(missing EventSwapVector[DevicePropertyNotify] handler)"
        )

        atom = struct.unpack_from(f"{c._byte_order}I", events[0].data, 8)[0]
        assert atom == prop, "DevicePropertyNotify atom not byte-swapped"


class TestXIRemovedClientPointer:
    """Regression test for removing a master that is a client pointer."""

    def test_remove_client_pointer_master(self, xserver, xi_xclient):
        """
        Removing a master frees its sprite. A client that had it as client
        pointer must get another one for its core pointer requests.
        """
        opcode = xi_xclient.query_extension(Extension.XI).opcode
        xi_xclient.send_request(xi.XIAddMasterRequest(opcode=opcode, name=b"cptr"))

        # find the new master pointer: use 1 (XIMasterPointer), name "cptr pointer"
        master = None
        for deviceid in range(4, 64):
            xi_xclient.send_request(
                xi.XIQueryDeviceRequest(opcode=opcode, deviceid=deviceid)
            )
            resp = xi_xclient.recv_response(timeout=5.0)
            if not isinstance(resp, X11Reply):
                continue
            use, name_len = struct.unpack_from("<H4xH", resp.data, 34)
            if use == 1 and resp.data[44 : 44 + name_len] == b"cptr pointer":
                master = deviceid
                break
        assert master is not None, "New master pointer not found"

        xi_xclient.send_request(
            xi.XISetClientPointerRequest(opcode=opcode, deviceid=master)
        )
        xi_xclient.send_request(xi.XIRemoveMasterRequest(opcode, master))

        # Core QueryPointer uses the client pointer
        xi_xclient.send_request(
            struct.pack("<BxHI", 38, 2, xi_xclient.root_window)
        )
        resp = xi_xclient.recv_response(timeout=5.0)
        assert isinstance(resp, X11Reply), f"Expected a reply, got {resp}"
        assert xserver.is_alive, "Server crashed"


class DeviceHelpers:
    @staticmethod
    def reply(conn):
        """Return the next reply or error, and skip core events."""
        resp = conn.recv_response(timeout=5.0)
        while isinstance(resp, X11Reply) and resp.data[0] != 1:
            resp = conn.recv_response(timeout=5.0)
        return resp

    def devices(self, conn, opcode):
        """Return {name: (id, use, attachment, enabled)} for every device."""
        conn.send_request(
            xi.XIQueryDeviceRequest(opcode=opcode, deviceid=xi.XIAllDevices)
        )
        resp = self.reply(conn)
        assert isinstance(resp, X11Reply), f"Expected a reply, got {resp}"
        found = {}
        offset = 32
        for _ in range(struct.unpack_from("<H", resp.data, 8)[0]):
            deviceid, use, attachment, num_classes, name_len, enabled = (
                struct.unpack_from("<HHHHHB", resp.data, offset)
            )
            offset += 12
            name = resp.data[offset : offset + name_len].decode()
            found[name] = (deviceid, use, attachment, bool(enabled))
            offset += (name_len + 3) & ~3
            for _ in range(num_classes):
                offset += 4 * struct.unpack_from("<H", resp.data, offset + 2)[0]
        return found

    def add_master(self, conn, opcode, name):
        """Add a master pair and return its (pointer id, keyboard id)."""
        conn.send_request(xi.XIAddMasterRequest(opcode=opcode, name=name.encode()))
        found = self.devices(conn, opcode)
        return found[f"{name} pointer"][0], found[f"{name} keyboard"][0]

    @staticmethod
    def set_enabled(conn, opcode, deviceid, enabled):
        conn.send_request(
            xi.XIChangePropertyRequest(
                opcode=opcode,
                deviceid=deviceid,
                property_atom=conn.intern_atom("Device Enabled"),
                type_atom=conn.intern_atom("INTEGER"),
                format=8,
                data=bytes([enabled]),
            )
        )

    def assert_error(self, conn, error, what):
        resp = self.reply(conn)
        assert isinstance(resp, X11Error), f"{what}: expected an error, got {resp}"
        assert resp.error_code == error, f"{what}: expected {error}, got {resp}"

    @staticmethod
    def connect(xserver):
        """Return a second client with XI2 initialized."""
        conn = RawX11Connection(xserver.display_num)
        opcode = conn.query_extension(Extension.XI).opcode
        conn.send_request(xi.XIQueryVersionRequest(opcode=opcode))
        conn.recv_response(timeout=5.0)
        return conn

    def grab(self, conn, opcode, deviceid, window=None, mode=1, paired=1, mask=0):
        """Grab a device with XI2 and return the status, 0 is success."""
        conn.send_request(
            xi.XIGrabDeviceRequest(
                opcode, deviceid, window or conn.root_window, mode, paired, mask
            )
        )
        resp = self.reply(conn)
        assert isinstance(resp, X11Reply), f"Expected a grab reply, got {resp}"
        return resp.data[8]

    @staticmethod
    def fake_input(conn, deviceid, event, detail):
        """
        Send an event from a slave device through XTEST. event counts from
        DeviceKeyPress: 0 and 1 for a key, 2 and 3 for a button.
        """
        first_event = conn.query_extension(Extension.XI).first_event
        conn.send_request(
            struct.pack(
                "<BBH BBxx II 8x hh 7x B",
                conn.query_extension("XTEST").opcode,
                2,  # FakeInput
                9,
                first_event + 1 + event,
                detail,
                0,  # time
                0,  # root
                0,  # rootX
                0,  # rootY
                deviceid,
            )
        )

    def key_is_down(self, conn, opcode, deviceid, key):
        conn.send_request(xi.XQueryDeviceStateRequest(opcode, deviceid))
        # The first key from another slave sends MappingNotify to all clients
        resp = self.reply(conn)
        assert isinstance(resp, X11Reply), f"Expected a reply, got {resp}"
        assert resp.data[32] == 0, "First class is not the key class"
        return bool(resp.data[36 + key // 8] & 1 << key % 8)

    def mapped_window(self, conn):
        window = conn.create_window()
        conn.send_request(x11.MapWindowRequest(window))
        return window

    def stop_clean(self, xserver):
        """Stop the server and check for ASAN errors, also during shutdown."""
        # stop() would close stderr, which the check needs
        xserver._process.terminate()
        xserver._process.wait(timeout=10)
        errors = xserver.get_asan_errors()
        assert not errors, "\n\n".join(str(e) for e in errors)


class TestXIMaster(DeviceHelpers):
    """A master is enabled from the time it is added until it is removed."""

    def assert_works(self, conn, opcode, name):
        """The pair is enabled, free, not frozen, and gets key events."""
        found = self.devices(conn, opcode)
        (ptr, *ptr_info), (kbd, *kbd_info) = (
            found[f"{name} {half}"] for half in ("pointer", "keyboard")
        )
        assert ptr_info == [xi.XIMasterPointer, kbd, True]
        assert kbd_info == [xi.XIMasterKeyboard, ptr, True]
        for dev in (ptr, kbd):
            assert self.grab(conn, opcode, dev) == 0
            conn.send_request(xi.XIUngrabDeviceRequest(opcode, dev))
        xtest = found[f"{name} XTEST keyboard"][0]
        self.fake_input(conn, xtest, 0, 38)
        assert self.key_is_down(conn, opcode, kbd, 38), "No key press"
        self.fake_input(conn, xtest, 1, 38)
        assert not self.key_is_down(conn, opcode, kbd, 38), "No key release"

    @pytest.mark.asan
    def test_add_disabled_refused(self, xserver, xi_xclient):
        """The XTest slaves of such a master also broke the shutdown."""
        opcode = xi_xclient.query_extension(Extension.XI).opcode
        before = self.devices(xi_xclient, opcode)
        xi_xclient.send_request(
            xi.XIAddMasterRequest(opcode=opcode, name=b"off", enable=0)
        )
        self.assert_error(xi_xclient, x11.BadAccess, "add disabled")
        assert self.devices(xi_xclient, opcode) == before
        self.add_master(xi_xclient, opcode, "on")
        self.assert_works(xi_xclient, opcode, "on")
        self.stop_clean(xserver)

    @pytest.mark.parametrize("how", ["property", "XI1 control"])
    @pytest.mark.parametrize("half", ["pointer", "keyboard"])
    @pytest.mark.parametrize("name", ["m", "Virtual core"])
    def test_disable_refused(self, xserver, xi_xclient, name, half, how):
        opcode = xi_xclient.query_extension(Extension.XI).opcode
        self.add_master(xi_xclient, opcode, "m")
        before = self.devices(xi_xclient, opcode)
        dev = before[f"{name} {half}"][0]
        if how == "property":
            self.set_enabled(xi_xclient, opcode, dev, False)
            error = x11.BadAccess
        else:
            xi_xclient.send_request(
                xi.XChangeDeviceControlRequest(
                    opcode,
                    xi.DEVICE_ENABLE,
                    dev,
                    struct.pack("<HHB3x", xi.DEVICE_ENABLE, 8, 0),
                )
            )
            error = x11.BadMatch
        self.assert_error(xi_xclient, error, f"disable by {how}")
        assert self.devices(xi_xclient, opcode) == before
        self.assert_works(xi_xclient, opcode, name)
        assert xserver.is_alive, "Server crashed"

    @pytest.mark.asan
    @pytest.mark.parametrize("slaves", ["float", "attach"])
    @pytest.mark.parametrize("remove", ["pointer", "keyboard"])
    @pytest.mark.parametrize(
        "state",
        [
            "idle",
            "pointer grabbed",
            "keyboard grabbed",
            "keyboard frozen by pointer grab",
            "pointer frozen by keyboard grab",
            "both grabbed and frozen",
            "focus",
        ],
    )
    def test_remove(self, xserver, xi_xclient, state, remove, slaves):
        """
        Removing a master disables it first. It may hold a grab, a focus and
        frozen events at that time.
        """
        opcode = xi_xclient.query_extension(Extension.XI).opcode
        start = self.devices(xi_xclient, opcode)
        ptr, kbd = self.add_master(xi_xclient, opcode, "m")
        found = self.devices(xi_xclient, opcode)
        for slave, master in (("Xvfb mouse", ptr), ("Xvfb keyboard", kbd)):
            xi_xclient.send_request(
                xi.XIAttachSlaveRequest(opcode, found[slave][0], master)
            )
        with self.connect(xserver) as other:
            window = self.mapped_window(other)
            grabs = {
                "pointer grabbed": [(ptr, 1, 1)],
                "keyboard grabbed": [(kbd, 1, 1)],
                "keyboard frozen by pointer grab": [(ptr, 1, 0)],
                "pointer frozen by keyboard grab": [(kbd, 1, 0)],
                "both grabbed and frozen": [(ptr, 0, 1), (kbd, 0, 1)],
            }
            for dev, mode, paired in grabs.get(state, []):
                assert self.grab(other, opcode, dev, window, mode, paired) == 0
            if state == "focus":
                other.send_request(xi.XISetFocusRequest(opcode, kbd, window))
                other.send_request(xi.XIGetFocusRequest(opcode, kbd))
                resp = self.reply(other)
                assert struct.unpack_from("<I", resp.data, 8)[0] == window
            # Buttons and keys that are down, queued if the master is frozen
            for slave, event, detail in (
                ("m XTEST pointer", 2, 1),
                ("Xvfb mouse", 2, 3),
                ("m XTEST keyboard", 0, 38),
                ("Xvfb keyboard", 0, 39),
            ):
                self.fake_input(xi_xclient, found[slave][0], event, detail)

            request = [opcode, ptr if remove == "pointer" else kbd]
            if slaves == "attach":
                request += [
                    xi.XIAttachToMaster,
                    xi.VirtualCorePointer,
                    xi.VirtualCoreKeyboard,
                ]
            xi_xclient.send_request(xi.XIRemoveMasterRequest(*request))
            after = self.devices(xi_xclient, opcode)
            assert set(after) == set(start), "Not removed"
            assert slaves == "float" or after == start
            other.send_request(x11.DestroyWindowRequest(window))
            self.devices(other, opcode)

            # The new master gets the same device ids
            assert self.add_master(xi_xclient, opcode, "new") == (ptr, kbd)
            self.assert_works(xi_xclient, opcode, "new")
            self.assert_works(xi_xclient, opcode, "Virtual core")
        self.devices(xi_xclient, opcode)
        self.stop_clean(xserver)

    @pytest.mark.asan
    @pytest.mark.parametrize("key_from", ["m XTEST keyboard", "Xvfb keyboard"])
    def test_remove_replays_events(self, xserver, xi_xclient, key_from):
        """
        A held key keeps a passive grab active that freezes the pointer.
        Removing the master releases the key, which ends the grab and replays
        the frozen button press. That starts another passive grab, which
        freezes the keyboard that is being removed.
        """
        opcode = xi_xclient.query_extension(Extension.XI).opcode
        start = self.devices(xi_xclient, opcode)
        ptr, kbd = self.add_master(xi_xclient, opcode, "m")
        found = self.devices(xi_xclient, opcode)
        xi_xclient.send_request(
            xi.XIAttachSlaveRequest(opcode, found["Xvfb keyboard"][0], kbd)
        )
        with self.connect(xserver) as other:
            root = other.root_window
            other.send_request(xi.XISetClientPointerRequest(opcode, ptr))
            # Core GrabKey and GrabButton, the other half is GrabModeSync
            other.send_request(
                struct.pack("<BBHIHBBBxxx", 33, 0, 4, root, 1 << 15, 38, 0, 1)
            )
            other.send_request(
                struct.pack(
                    "<BBHIHBBIIBxH", 28, 0, 6, root, 1 << 2, 1, 0, 0, 0, 1, 1 << 15
                )
            )
            self.devices(other, opcode)

            def events():
                """Return the core event types that other got since last time."""
                other.send_request(xi.XIQueryVersionRequest(opcode=opcode))
                found = []
                while True:
                    resp = other.recv_response(timeout=5.0)
                    assert isinstance(resp, X11Reply), f"Unexpected {resp}"
                    if resp.data[0] == 1:
                        return found
                    found.append(resp.data[0])

            self.fake_input(xi_xclient, found[key_from][0], 0, 38)
            assert self.grab(xi_xclient, opcode, ptr) == 4, "Pointer is not frozen"
            assert 2 in events(), "No KeyPress"
            self.fake_input(xi_xclient, found["m XTEST pointer"][0], 2, 1)
            self.devices(xi_xclient, opcode)
            assert 4 not in events(), "ButtonPress was not frozen"

            xi_xclient.send_request(xi.XIRemoveMasterRequest(opcode, ptr))
            assert set(self.devices(xi_xclient, opcode)) == set(start)
            assert 4 in events(), "ButtonPress was not replayed"

            assert self.add_master(xi_xclient, opcode, "new") == (ptr, kbd)
            self.assert_works(xi_xclient, opcode, "new")
            self.assert_works(xi_xclient, opcode, "Virtual core")
        self.stop_clean(xserver)

    def test_devices_run_out(self, xserver, xi_xclient):
        """A master that can't be added completely must not stay."""
        opcode = xi_xclient.query_extension(Extension.XI).opcode
        found = {}
        while True:
            count = len(found)
            xi_xclient.send_request(
                xi.XIAddMasterRequest(opcode=opcode, name=b"%d" % count)
            )
            xi_xclient.send_request(xi.XIQueryVersionRequest(opcode=opcode))
            resp = self.reply(xi_xclient)
            if isinstance(resp, X11Error):
                break
            found = self.devices(xi_xclient, opcode)
            assert len(found) > count
        assert resp.error_code == x11.BadAlloc
        self.reply(xi_xclient)
        assert self.devices(xi_xclient, opcode) == found
        assert all(enabled for _, _, _, enabled in found.values())
        assert xserver.is_alive, "Server crashed"

    @pytest.mark.asan
    def test_shutdown_with_grabs_and_focus(self, xserver, xi_xclient):
        """Shutdown disables every device that is still enabled."""
        opcode = xi_xclient.query_extension(Extension.XI).opcode
        ptr, kbd = self.add_master(xi_xclient, opcode, "m")
        slave = self.devices(xi_xclient, opcode)["Xvfb mouse"][0]
        xi_xclient.send_request(
            xi.XISetFocusRequest(opcode, kbd, xi_xclient.root_window)
        )
        for dev in (ptr, kbd, slave):
            assert self.grab(xi_xclient, opcode, dev) == 0
        self.set_enabled(xi_xclient, opcode, slave, False)
        self.devices(xi_xclient, opcode)
        self.stop_clean(xserver)


@pytest.mark.parametrize("name", ["Xvfb mouse", "Xvfb keyboard"])
class TestXIDisabledSlave(DeviceHelpers):
    """A slave can be disabled, for example a touchpad or on a VT switch."""

    def slave(self, conn, name):
        opcode = conn.query_extension(Extension.XI).opcode
        return opcode, self.devices(conn, opcode)[name][0]

    @pytest.mark.parametrize("version", ["XI1", "XI2"])
    def test_grab_refused(self, xserver, xi_xclient, name, version):
        opcode, slave = self.slave(xi_xclient, name)

        def status():
            if version == "XI2":
                return self.grab(xi_xclient, opcode, slave)
            xi_xclient.send_request(
                xi.XGrabDeviceRequest(opcode, slave, xi_xclient.root_window)
            )
            resp = self.reply(xi_xclient)
            assert isinstance(resp, X11Reply), f"Expected a reply, got {resp}"
            return resp.data[8]

        self.set_enabled(xi_xclient, opcode, slave, False)
        assert status() == xi.XIAlreadyGrabbed
        self.set_enabled(xi_xclient, opcode, slave, True)
        assert status() == 0
        assert xserver.is_alive, "Server crashed"

    @pytest.mark.parametrize("to", ["window", "PointerWindow", "InputFocus"])
    def test_send_event_refused(self, xserver, xi_xclient, name, to):
        opcode, slave = self.slave(xi_xclient, name)
        ext = xi_xclient.query_extension(Extension.XI)
        destination = {"PointerWindow": 0, "InputFocus": 1}.get(to)
        if destination is None:
            destination = self.mapped_window(xi_xclient)
        request = xi.XSendExtensionEventRequest(
            opcode, slave, destination, ext.first_event + 1
        )
        self.set_enabled(xi_xclient, opcode, slave, False)
        xi_xclient.send_request(request)
        self.assert_error(xi_xclient, ext.first_error, "send event")
        self.set_enabled(xi_xclient, opcode, slave, True)
        self.devices(xi_xclient, opcode)
        xi_xclient.send_request(request)
        # An error would arrive here first
        self.devices(xi_xclient, opcode)
        assert xserver.is_alive, "Server crashed"

    @pytest.mark.parametrize("version", ["XI1", "XI2"])
    def test_ungrab(self, xserver, xi_xclient, name, version):
        """A slave keeps its grab while disabled, as on a VT switch."""
        opcode, slave = self.slave(xi_xclient, name)
        if version == "XI2":
            assert self.grab(xi_xclient, opcode, slave) == 0
            ungrab = xi.XIUngrabDeviceRequest(opcode, slave)
        else:
            xi_xclient.send_request(
                xi.XGrabDeviceRequest(opcode, slave, xi_xclient.root_window)
            )
            assert self.reply(xi_xclient).data[8] == 0
            ungrab = xi.XUngrabDeviceRequest(opcode, slave)
        with self.connect(xserver) as other:
            self.set_enabled(xi_xclient, opcode, slave, False)
            self.set_enabled(xi_xclient, opcode, slave, True)
            self.devices(xi_xclient, opcode)
            assert self.grab(other, opcode, slave) == 1, "Grab was lost"

            self.set_enabled(xi_xclient, opcode, slave, False)
            xi_xclient.send_request(ungrab)
            self.set_enabled(xi_xclient, opcode, slave, True)
            self.devices(xi_xclient, opcode)
            assert self.grab(other, opcode, slave) == 0, "Slave still held"
        assert xserver.is_alive, "Server crashed"

    @pytest.mark.parametrize("has", ["grab", "focus", "focus, passive grab"])
    def test_destroy_window(self, xserver, xi_xclient, name, has):
        """
        The slave has a grab on the window, or its focus. The focus reverts to
        the root window, which can have a passive FocusIn grab.
        """
        if has != "grab" and name == "Xvfb mouse":
            pytest.skip("Only a keyboard has a focus")
        opcode, slave = self.slave(xi_xclient, name)
        window = self.mapped_window(xi_xclient)
        if has == "focus, passive grab":
            xi_xclient.send_request(
                xi.XIPassiveGrabDeviceRequest(
                    opcode,
                    xi_xclient.root_window,
                    0,
                    slave,
                    grab_type=xi.XIGrabtypeFocusIn,
                )
            )
            resp = self.reply(xi_xclient)
            assert isinstance(resp, X11Reply), f"Expected a reply, got {resp}"
        if has != "grab":
            xi_xclient.send_request(xi.XISetFocusRequest(opcode, slave, window))
            xi_xclient.send_request(xi.XIGetFocusRequest(opcode, slave))
            resp = self.reply(xi_xclient)
            assert struct.unpack_from("<I", resp.data, 8)[0] == window
        else:
            assert self.grab(xi_xclient, opcode, slave, window) == 0
        self.set_enabled(xi_xclient, opcode, slave, False)
        xi_xclient.send_request(x11.DestroyWindowRequest(window))
        self.set_enabled(xi_xclient, opcode, slave, True)
        self.devices(xi_xclient, opcode)
        if has != "focus, passive grab":
            with self.connect(xserver) as other:
                assert self.grab(other, opcode, slave) == 0, "Slave still held"
        assert xserver.is_alive, "Server crashed"

    def test_client_exit(self, xserver, xi_xclient, name):
        """The slave must come back thawed and free for other clients."""
        opcode, slave = self.slave(xi_xclient, name)
        with self.connect(xserver) as other:
            assert self.grab(other, opcode, slave, mode=0) == 0
            self.set_enabled(other, opcode, slave, False)
            self.devices(other, opcode)
        # Give the server a few rounds to handle the disconnect
        for _ in range(5):
            self.devices(xi_xclient, opcode)
        self.set_enabled(xi_xclient, opcode, slave, True)
        if name == "Xvfb keyboard":
            self.fake_input(xi_xclient, slave, 0, 39)
            assert self.key_is_down(xi_xclient, opcode, slave, 39), "Still frozen"
            self.fake_input(xi_xclient, slave, 1, 39)
        assert self.grab(xi_xclient, opcode, slave) == 0, "Slave still held"
        assert xserver.is_alive, "Server crashed"

    @pytest.mark.parametrize("master", ["stays", "removed"])
    def test_replay(self, xserver, xi_xclient, name, master):
        """
        There is no sprite to replay the frozen event with, unless the end of
        the grab returns the slave to its master.
        """
        if name == "Xvfb mouse":
            pytest.skip("The test waits for a key")
        opcode, slave = self.slave(xi_xclient, name)
        ptr, kbd = self.add_master(xi_xclient, opcode, "m")
        xi_xclient.send_request(xi.XIAttachSlaveRequest(opcode, slave, kbd))
        self.devices(xi_xclient, opcode)
        with self.connect(xserver) as other:
            # Don't read from this client any more, it gets the key event
            key_press = 1 << 2
            assert self.grab(other, opcode, slave, mode=0, mask=key_press) == 0
            other.send_request(xi.XIAllowEventsRequest(opcode, slave, xi.XISyncDevice))
            self.fake_input(other, slave, 0, 38)
            for _ in range(50):
                if self.key_is_down(xi_xclient, opcode, slave, 38):
                    break
            else:
                pytest.fail("Key press did not arrive")
            if master == "removed":
                xi_xclient.send_request(xi.XIRemoveMasterRequest(opcode, ptr))
            self.set_enabled(xi_xclient, opcode, slave, False)
            self.devices(xi_xclient, opcode)
            other.send_request(
                xi.XIAllowEventsRequest(opcode, slave, xi.XIReplayDevice)
            )
            for _ in range(5):
                self.devices(xi_xclient, opcode)
            self.set_enabled(xi_xclient, opcode, slave, True)
            assert self.grab(xi_xclient, opcode, slave) == 0, "Slave still held"
        assert xserver.is_alive, "Server crashed"

    @pytest.mark.asan
    @pytest.mark.parametrize("remove_master", [False, True])
    def test_returns_to_its_master(self, xserver, xi_xclient, name, remove_master):
        """Also when it is disabled at the time of the ungrab."""
        opcode, slave = self.slave(xi_xclient, name)
        ptr, kbd = self.add_master(xi_xclient, opcode, "m")
        master = ptr if name == "Xvfb mouse" else kbd
        xi_xclient.send_request(xi.XIAttachSlaveRequest(opcode, slave, master))
        assert self.grab(xi_xclient, opcode, slave) == 0
        self.set_enabled(xi_xclient, opcode, slave, False)
        xi_xclient.send_request(xi.XIUngrabDeviceRequest(opcode, slave))
        assert self.devices(xi_xclient, opcode)[name][2:] == (master, False)
        if remove_master:
            xi_xclient.send_request(xi.XIRemoveMasterRequest(opcode, ptr))
        self.set_enabled(xi_xclient, opcode, slave, True)
        found = self.devices(xi_xclient, opcode)[name]
        assert found[3], "Slave was not enabled"
        assert remove_master or found[2] == master
        self.stop_clean(xserver)
