# SPDX-License-Identifier: MIT
#
# XI/XI2 (XInput) extension protocol request builders

import struct
from dataclasses import dataclass

# XI (v1) minor opcodes
XGrabDevice = 13
XUngrabDevice = 14
XQueryDeviceState = 30
XSendExtensionEvent = 31
XChangeDeviceControl = 35
XChangeDeviceProperty = 37
XGetDeviceProperty = 39

# XI2 minor opcodes
XIChangeCursor = 42
XIChangeHierarchy = 43
XISetClientPointer = 44
XIQueryVersion = 47
XIQueryDevice = 48
XISetFocus = 49
XIGetFocus = 50
XIGrabDevice = 51
XIUngrabDevice = 52
XIAllowEvents = 53
XIPassiveGrabDevice = 54
XIPassiveUngrabDevice = 55
XIChangeProperty = 57
XIGetProperty = 59

XI2_MAJOR = 2
XI2_MINOR = 4

# Grab types
XIGrabtypeButton = 0
XIGrabtypeKeycode = 1
XIGrabtypeEnter = 2
XIGrabtypeFocusIn = 3

# Grab modes
XIGrabModeSync = 0
XIGrabModeAsync = 1

# Special values
XIAllDevices = 0
XIAllMasterDevices = 1
XIAnyModifier = 1 << 31

# Grab status codes (returned as X11 error codes when used as
# ProcXIPassiveGrabDevice return values)
XIAlreadyGrabbed = 1

# XIChangeHierarchy change types and XIRemoveMaster return modes
XIRemoveMaster = 2
XIAttachSlave = 3
XIAttachToMaster = 1
XIFloating = 2

# Device uses in an XIQueryDevice reply
XIMasterPointer = 1
XIMasterKeyboard = 2

# XIAllowEvents modes
XIAsyncDevice = 0
XISyncDevice = 1
XIReplayDevice = 2

# Property modes
PropModeReplace = 0
PropModePrepend = 1
PropModeAppend = 2

# Virtual core device IDs (always present)
VirtualCorePointer = 2
VirtualCoreKeyboard = 3

# Device control types (for XChangeDeviceControl)
DEVICE_RESOLUTION = 1
DEVICE_ABS_CALIB = 2
DEVICE_ABS_AREA = 3
DEVICE_CORE = 4
DEVICE_ENABLE = 5


@dataclass
class XIQueryVersionRequest:
    """XIQueryVersion request."""

    opcode: int
    major: int = XI2_MAJOR
    minor: int = XI2_MINOR

    def to_bytes(self, byte_order: str = "<") -> bytes:
        return struct.pack(
            f"{byte_order}BBHHH",
            self.opcode,
            XIQueryVersion,
            2,  # 8 bytes = 2 words
            self.major,
            self.minor,
        )


@dataclass
class XIAddMasterRequest:
    """XIChangeHierarchy request with a single XIAddMaster change."""

    opcode: int
    name: bytes
    send_core: int = 1
    enable: int = 1

    def to_bytes(self, byte_order: str = "<") -> bytes:
        pad = (-len(self.name)) % 4
        change_len = 2 + (len(self.name) + pad) // 4  # in 4-byte units
        return struct.pack(
            f"{byte_order}BBH B3x HHHBB",
            self.opcode,
            XIChangeHierarchy,
            2 + change_len,
            1,  # num_changes
            1,  # XIAddMaster
            change_len,
            len(self.name),
            self.send_core,
            self.enable,
        ) + self.name + b"\0" * pad


@dataclass
class XIRemoveMasterRequest:
    """XIChangeHierarchy request with a single XIRemoveMaster change."""

    opcode: int
    deviceid: int
    return_mode: int = XIFloating
    return_pointer: int = 0
    return_keyboard: int = 0

    def to_bytes(self, byte_order: str = "<") -> bytes:
        return struct.pack(
            f"{byte_order}BBH B3x HHHBxHH",
            self.opcode,
            XIChangeHierarchy,
            5,
            1,  # num_changes
            XIRemoveMaster,
            3,
            self.deviceid,
            self.return_mode,
            self.return_pointer,
            self.return_keyboard,
        )


@dataclass
class XIAttachSlaveRequest:
    """XIChangeHierarchy request with a single XIAttachSlave change."""

    opcode: int
    deviceid: int
    new_master: int

    def to_bytes(self, byte_order: str = "<") -> bytes:
        return struct.pack(
            f"{byte_order}BBH B3x HHHH",
            self.opcode,
            XIChangeHierarchy,
            4,
            1,  # num_changes
            XIAttachSlave,
            2,
            self.deviceid,
            self.new_master,
        )


@dataclass
class XISetFocusRequest:
    """XISetFocus request."""

    opcode: int
    deviceid: int
    focus: int

    def to_bytes(self, byte_order: str = "<") -> bytes:
        return struct.pack(
            f"{byte_order}BBH IIH2x",
            self.opcode,
            XISetFocus,
            4,
            self.focus,
            0,  # time = CurrentTime
            self.deviceid,
        )


@dataclass
class XIGetFocusRequest:
    """XIGetFocus request."""

    opcode: int
    deviceid: int

    def to_bytes(self, byte_order: str = "<") -> bytes:
        return struct.pack(
            f"{byte_order}BBH H2x", self.opcode, XIGetFocus, 2, self.deviceid
        )


@dataclass
class XIGrabDeviceRequest:
    """XIGrabDevice request."""

    opcode: int
    deviceid: int
    grab_window: int
    grab_mode: int = XIGrabModeAsync
    paired_device_mode: int = XIGrabModeAsync
    mask: int = 0

    def to_bytes(self, byte_order: str = "<") -> bytes:
        return struct.pack(
            f"{byte_order}BBH III HBBBxH I",
            self.opcode,
            XIGrabDevice,
            7,
            self.grab_window,
            0,  # time = CurrentTime
            0,  # cursor = None
            self.deviceid,
            self.grab_mode,
            self.paired_device_mode,
            0,  # owner_events
            1,  # mask_len
            self.mask,
        )


@dataclass
class XGrabDeviceRequest:
    """XI 1.x GrabDevice request with no event classes."""

    opcode: int
    deviceid: int
    grab_window: int

    def to_bytes(self, byte_order: str = "<") -> bytes:
        return struct.pack(
            f"{byte_order}BBH II HBB BBxx",
            self.opcode,
            XGrabDevice,
            5,
            self.grab_window,
            0,  # time = CurrentTime
            0,  # event_count
            XIGrabModeAsync,  # this_device_mode
            XIGrabModeAsync,  # other_devices_mode
            0,  # owner_events
            self.deviceid,
        )


@dataclass
class XUngrabDeviceRequest:
    """XI 1.x UngrabDevice request."""

    opcode: int
    deviceid: int

    def to_bytes(self, byte_order: str = "<") -> bytes:
        return struct.pack(
            f"{byte_order}BBH I B3x", self.opcode, XUngrabDevice, 3, 0, self.deviceid
        )


@dataclass
class XQueryDeviceStateRequest:
    """XI 1.x QueryDeviceState request."""

    opcode: int
    deviceid: int

    def to_bytes(self, byte_order: str = "<") -> bytes:
        return struct.pack(
            f"{byte_order}BBH B3x", self.opcode, XQueryDeviceState, 2, self.deviceid
        )


@dataclass
class XSendExtensionEventRequest:
    """XI 1.x SendExtensionEvent request with one event and no classes."""

    opcode: int
    deviceid: int
    destination: int
    event_type: int

    def to_bytes(self, byte_order: str = "<") -> bytes:
        return struct.pack(
            f"{byte_order}BBH I BBH B3x B31x",
            self.opcode,
            XSendExtensionEvent,
            12,
            self.destination,
            self.deviceid,
            0,  # propagate
            0,  # count
            1,  # num_events
            self.event_type,
        )


@dataclass
class XIUngrabDeviceRequest:
    """XIUngrabDevice request."""

    opcode: int
    deviceid: int

    def to_bytes(self, byte_order: str = "<") -> bytes:
        return struct.pack(
            f"{byte_order}BBH IH2x",
            self.opcode,
            XIUngrabDevice,
            3,
            0,  # time = CurrentTime
            self.deviceid,
        )


@dataclass
class XIAllowEventsRequest:
    """XIAllowEvents request (XI 2.2 layout)."""

    opcode: int
    deviceid: int
    mode: int = XIAsyncDevice

    def to_bytes(self, byte_order: str = "<") -> bytes:
        return struct.pack(
            f"{byte_order}BBH IHBx II",
            self.opcode,
            XIAllowEvents,
            5,
            0,  # time = CurrentTime
            self.deviceid,
            self.mode,
            0,  # touchid
            0,  # grab_window
        )


@dataclass
class XISetClientPointerRequest:
    """XISetClientPointer request; window 0 means the requesting client."""

    opcode: int
    deviceid: int
    window: int = 0

    def to_bytes(self, byte_order: str = "<") -> bytes:
        return struct.pack(
            f"{byte_order}BBH I H2x",
            self.opcode,
            XISetClientPointer,
            3,
            self.window,
            self.deviceid,
        )


@dataclass
class XIQueryDeviceRequest:
    """XIQueryDevice request."""

    opcode: int
    deviceid: int

    def to_bytes(self, byte_order: str = "<") -> bytes:
        return struct.pack(
            f"{byte_order}BBH H2x",
            self.opcode,
            XIQueryDevice,
            2,
            self.deviceid,
        )


@dataclass
class XIChangeCursorRequest:
    """XIChangeCursor request."""

    opcode: int
    window: int
    cursor: int
    deviceid: int = XIAllMasterDevices

    def to_bytes(self, byte_order: str = "<") -> bytes:
        return struct.pack(
            f"{byte_order}BBH II HH",
            self.opcode,
            XIChangeCursor,
            4,
            self.window,
            self.cursor,
            self.deviceid,
            0,  # pad
        )


@dataclass
class XIPassiveGrabDeviceRequest:
    """XIPassiveGrabDevice request."""

    opcode: int
    grab_window: int
    detail: int
    deviceid: int = XIAllMasterDevices
    grab_type: int = XIGrabtypeButton
    grab_mode: int = XIGrabModeAsync
    paired_device_mode: int = XIGrabModeAsync
    owner_events: bool = False
    mask: bytes = b"\x00" * 4
    modifiers: list[int] | None = None

    def to_bytes(self, byte_order: str = "<") -> bytes:
        mods = self.modifiers if self.modifiers is not None else [XIAnyModifier]
        num_modifiers = len(mods)

        mask_padded = self.mask + b"\x00" * ((4 - len(self.mask) % 4) % 4)
        mask_len = len(mask_padded) // 4

        # Header: 32 bytes, mask: mask_len*4, modifiers: num_modifiers*4
        total = 32 + len(mask_padded) + num_modifiers * 4
        length = total // 4

        header = struct.pack(
            f"{byte_order}BBH IIII HHH BBBB H",
            self.opcode,
            XIPassiveGrabDevice,
            length,
            0,  # time = CurrentTime
            self.grab_window,
            0,  # cursor = None
            self.detail,
            self.deviceid,
            num_modifiers,
            mask_len,
            self.grab_type,
            self.grab_mode,
            self.paired_device_mode,
            1 if self.owner_events else 0,
            0,  # pad
        )

        mod_data = b""
        for mod in mods:
            mod_data += struct.pack(f"{byte_order}I", mod)

        return header + mask_padded + mod_data


@dataclass
class XIPassiveUngrabDeviceRequest:
    """XIPassiveUngrabDevice request."""

    opcode: int
    grab_window: int
    detail: int
    deviceid: int = XIAllMasterDevices
    grab_type: int = XIGrabtypeButton
    modifiers: list[int] | None = None

    def to_bytes(self, byte_order: str = "<") -> bytes:
        mods = self.modifiers if self.modifiers is not None else [XIAnyModifier]
        num_modifiers = len(mods)

        # Header is 20 bytes, followed by num_modifiers * 4 bytes
        length = (20 + num_modifiers * 4) // 4

        header = struct.pack(
            f"{byte_order}BBH II HH Bx H",
            self.opcode,
            XIPassiveUngrabDevice,
            length,
            self.grab_window,
            self.detail,
            self.deviceid,
            num_modifiers,
            self.grab_type,
            # pad0, pad1
            0,
        )

        mod_data = b""
        for mod in mods:
            mod_data += struct.pack(f"{byte_order}I", mod)

        return header + mod_data


@dataclass
class XIChangePropertyRequest:
    """XIChangeProperty request."""

    opcode: int
    deviceid: int
    property_atom: int
    type_atom: int
    format: int = 32
    mode: int = PropModeReplace
    data: bytes = b""
    num_items: int | None = None

    def to_bytes(self, byte_order: str = "<") -> bytes:
        num_items = (
            self.num_items
            if self.num_items is not None
            else (len(self.data) // (self.format // 8) if self.data else 0)
        )

        total_bytes = 20 + len(self.data)
        pad_len = (4 - total_bytes % 4) % 4
        total_bytes += pad_len
        length = total_bytes // 4

        header = struct.pack(
            f"{byte_order}BBH HBB II I",
            self.opcode,
            XIChangeProperty,
            length,
            self.deviceid,
            self.mode,
            self.format,
            self.property_atom,
            self.type_atom,
            num_items,
        )
        return header + self.data + b"\x00" * pad_len


@dataclass
class XIGetPropertyRequest:
    """XIGetProperty request."""

    opcode: int
    deviceid: int
    property_atom: int
    type_atom: int = 0  # AnyPropertyType
    offset: int = 0
    length: int = 0xFFFF
    delete: bool = False

    def to_bytes(self, byte_order: str = "<") -> bytes:
        return struct.pack(
            f"{byte_order}BBH HBx II II",
            self.opcode,
            XIGetProperty,
            6,  # 24 bytes = 6 words
            self.deviceid,
            1 if self.delete else 0,
            self.property_atom,
            self.type_atom,
            self.offset,
            self.length,
        )


@dataclass
class XChangeDevicePropertyRequest:
    """XChangeDeviceProperty request (XI v1, minor opcode 37).

    Wire format (xChangeDevicePropertyReq):
        opcode(1) + ReqType(1) + length(2) + property(4) + type(4) +
        deviceid(1) + format(1) + mode(1) + pad(1) + nUnits(4)
    Total header: 20 bytes, followed by property data.
    """

    opcode: int
    deviceid: int
    property_atom: int
    type_atom: int
    format: int = 32
    mode: int = PropModeReplace
    data: bytes = b""
    num_items: int | None = None

    def to_bytes(self, byte_order: str = "<") -> bytes:
        num_items = (
            self.num_items
            if self.num_items is not None
            else (len(self.data) // (self.format // 8) if self.data else 0)
        )

        total_bytes = 20 + len(self.data)
        pad_len = (4 - total_bytes % 4) % 4
        total_bytes += pad_len
        length = total_bytes // 4

        header = struct.pack(
            f"{byte_order}BBH II BBBx I",
            self.opcode,
            XChangeDeviceProperty,
            length,
            self.property_atom,
            self.type_atom,
            self.deviceid,
            self.format,
            self.mode,
            num_items,
        )
        return header + self.data + b"\x00" * pad_len


@dataclass
class XGetDevicePropertyRequest:
    """XGetDeviceProperty request (XI v1, minor opcode 39).

    Wire format (xGetDevicePropertyReq):
        opcode(1) + ReqType(1) + length(2) + property(4) + type(4) +
        longOffset(4) + longLength(4) + deviceid(1) + delete(1) + pad(2)
    Total: 24 bytes = 6 words.
    """

    opcode: int
    deviceid: int
    property_atom: int
    type_atom: int = 0  # AnyPropertyType
    offset: int = 0
    req_length: int = 0xFFFF
    delete: bool = False

    def to_bytes(self, byte_order: str = "<") -> bytes:
        return struct.pack(
            f"{byte_order}BBH II II BBxx",
            self.opcode,
            XGetDeviceProperty,
            6,  # 24 bytes = 6 words
            self.property_atom,
            self.type_atom,
            self.offset,
            self.req_length,
            self.deviceid,
            1 if self.delete else 0,
        )


@dataclass
class XChangeDeviceControlRequest:
    """XChangeDeviceControl request (XI v1, minor opcode 35).

    The request header is 8 bytes (xChangeDeviceControlReq), followed by
    a device control structure that depends on the control type.
    For DEVICE_RESOLUTION, the control is xDeviceResolutionCtl (12 bytes)
    followed by num_valuators CARD32 values.
    """

    opcode: int
    control: int
    deviceid: int
    control_data: bytes = b""

    def to_bytes(self, byte_order: str = "<") -> bytes:
        total = 8 + len(self.control_data)
        pad_len = (4 - total % 4) % 4
        length = (total + pad_len) // 4

        header = struct.pack(
            f"{byte_order}BBH HBx",
            self.opcode,
            XChangeDeviceControl,
            length,
            self.control,
            self.deviceid,
        )
        return header + self.control_data + b"\x00" * pad_len


@dataclass
class DeviceResolutionCtl:
    """xDeviceResolutionCtl structure (8 bytes + valuator values).

    control(2) + length(2) + first_valuator(1) + num_valuators(1) + pad(2)
    followed by num_valuators CARD32 resolution values.
    """

    first_valuator: int = 0
    num_valuators: int = 0
    resolutions: list[int] | None = None

    def to_bytes(self, byte_order: str = "<") -> bytes:
        vals = self.resolutions if self.resolutions is not None else []
        val_data = b""
        for v in vals:
            val_data += struct.pack(f"{byte_order}I", v)

        ctl_length = (8 + len(val_data)) // 4

        header = struct.pack(
            f"{byte_order}HH BB xx",
            DEVICE_RESOLUTION,
            ctl_length,
            self.first_valuator,
            self.num_valuators,
        )
        return header + val_data


# XI (v1) minor opcode for XSelectExtensionEvent
XSelectExtensionEvent = 6

# Event type offset of DevicePropertyNotify from the extension's first_event
# (see FixExtensionEvents() in Xext/xinput/extinit.c: it is the 17th device
# event, i.e. DeviceValuator + 16).
DevicePropertyNotify_offset = 16


@dataclass
class XSelectExtensionEventRequest:
    """XSelectExtensionEvent request (XI v1, minor opcode 6).

    Wire format (xSelectExtensionEventReq):
        opcode(1) + ReqType(1) + length(2) + window(4) + count(2) + pad(2)
        followed by ``count`` XEventClass (CARD32) values.

    An XEventClass is ``(device_id << 8) | (event_type & 0xff)``.
    """

    opcode: int
    window: int
    event_classes: list[int]

    def to_bytes(self, byte_order: str = "<") -> bytes:
        count = len(self.event_classes)
        header = struct.pack(
            f"{byte_order}BBH I HH",
            self.opcode,
            XSelectExtensionEvent,
            3 + count,
            self.window,
            count,
            0,
        )
        body = b"".join(
            struct.pack(f"{byte_order}I", c) for c in self.event_classes
        )
        return header + body
