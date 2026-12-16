"""
Thin UsbDkHelper.dll wrapper exposing enumerate/claim/bulk/control.
Bypasses libusb entirely; needed because libusb's UsbDk backend is broken
in recent builds (returns -12 NOT_SUPPORTED on init).

Usage:
    import usbdk_backend as u
    dev = u.find(0x0fca, 0x0001)   # waits/polls
    h = u.open(dev)
    u.control(h, 0x40, 0xAB, 0, 0, payload)
    u.write(h, 0x02, data)
    data = u.read(h, 0x82, 512, timeout_ms=3000)
    u.close(h)
"""
import ctypes, ctypes.wintypes as wt, os, time, sys

USBDK_DIR = r"C:\Program Files\UsbDk Runtime Library"
try:
    os.add_dll_directory(USBDK_DIR)
except Exception:
    pass

helper = ctypes.CDLL(os.path.join(USBDK_DIR, "UsbDkHelper.dll"))

MAX_DEVICE_ID_LEN = 200

class USB_DK_DEVICE_ID(ctypes.Structure):
    _fields_ = [
        ("DeviceID", ctypes.c_wchar * MAX_DEVICE_ID_LEN),
        ("InstanceID", ctypes.c_wchar * MAX_DEVICE_ID_LEN),
    ]

class USB_DEVICE_DESCRIPTOR(ctypes.Structure):
    _pack_ = 1
    _fields_ = [
        ("bLength", ctypes.c_ubyte),
        ("bDescriptorType", ctypes.c_ubyte),
        ("bcdUSB", ctypes.c_ushort),
        ("bDeviceClass", ctypes.c_ubyte),
        ("bDeviceSubClass", ctypes.c_ubyte),
        ("bDeviceProtocol", ctypes.c_ubyte),
        ("bMaxPacketSize0", ctypes.c_ubyte),
        ("idVendor", ctypes.c_ushort),
        ("idProduct", ctypes.c_ushort),
        ("bcdDevice", ctypes.c_ushort),
        ("iManufacturer", ctypes.c_ubyte),
        ("iProduct", ctypes.c_ubyte),
        ("iSerialNumber", ctypes.c_ubyte),
        ("bNumConfigurations", ctypes.c_ubyte),
    ]

class USB_DK_DEVICE_INFO(ctypes.Structure):
    _fields_ = [
        ("ID", USB_DK_DEVICE_ID),
        ("FilterID", ctypes.c_uint64),
        ("Port", ctypes.c_uint64),
        ("Speed", ctypes.c_uint64),
        ("DeviceDescriptor", USB_DEVICE_DESCRIPTOR),
    ]

# TransferType enum
ControlTransferType = 0
BulkTransferType = 1
IntertruptTransferType = 2
IsochronousTransferType = 3

# Result
TransferSuccess = 0
TransferFailure = 1
TransferSuccessAsync = 2

class USB_DK_TRANSFER_REQUEST(ctypes.Structure):
    _fields_ = [
        ("EndpointAddress", ctypes.c_uint64),
        ("Buffer", ctypes.c_void_p),
        ("BufferLength", ctypes.c_uint64),
        ("TransferType", ctypes.c_uint64),
        ("Result", ctypes.c_uint64),
    ]

# Signatures (actual exports are prefixed UsbDk_)
helper.UsbDk_GetDevicesList.argtypes = [ctypes.POINTER(ctypes.POINTER(USB_DK_DEVICE_INFO)), ctypes.POINTER(ctypes.c_uint32)]
helper.UsbDk_GetDevicesList.restype = ctypes.c_int

helper.UsbDk_ReleaseDevicesList.argtypes = [ctypes.POINTER(USB_DK_DEVICE_INFO)]
helper.UsbDk_ReleaseDevicesList.restype = None

helper.UsbDk_StartRedirect.argtypes = [ctypes.POINTER(USB_DK_DEVICE_ID)]
helper.UsbDk_StartRedirect.restype = wt.HANDLE

helper.UsbDk_StopRedirect.argtypes = [wt.HANDLE]
helper.UsbDk_StopRedirect.restype = ctypes.c_int

helper.UsbDk_WritePipe.argtypes = [wt.HANDLE, ctypes.POINTER(USB_DK_TRANSFER_REQUEST), ctypes.c_void_p]
helper.UsbDk_WritePipe.restype = ctypes.c_int

helper.UsbDk_ReadPipe.argtypes = [wt.HANDLE, ctypes.POINTER(USB_DK_TRANSFER_REQUEST), ctypes.c_void_p]
helper.UsbDk_ReadPipe.restype = ctypes.c_int

helper.UsbDk_ResetDevice.argtypes = [wt.HANDLE]
helper.UsbDk_ResetDevice.restype = ctypes.c_int

helper.UsbDk_AbortPipe.argtypes = [wt.HANDLE, ctypes.c_uint64]
helper.UsbDk_AbortPipe.restype = ctypes.c_int

helper.UsbDk_SetAltsetting.argtypes = [wt.HANDLE, ctypes.c_uint64, ctypes.c_uint64]
helper.UsbDk_SetAltsetting.restype = ctypes.c_int

# Aliases for brevity in the rest of this file
helper_get_list = helper.UsbDk_GetDevicesList
helper_rel_list = helper.UsbDk_ReleaseDevicesList
helper_start = helper.UsbDk_StartRedirect
helper_stop = helper.UsbDk_StopRedirect
helper_write = helper.UsbDk_WritePipe
helper_read = helper.UsbDk_ReadPipe
helper_abort = helper.UsbDk_AbortPipe
helper_reset = helper.UsbDk_ResetDevice
helper_setalt = helper.UsbDk_SetAltsetting


def enumerate_devices():
    """Return list of USB_DK_DEVICE_INFO snapshots."""
    plist = ctypes.POINTER(USB_DK_DEVICE_INFO)()
    count = ctypes.c_uint32(0)
    ok = helper_get_list(ctypes.byref(plist), ctypes.byref(count))
    if not ok:
        return []
    out = []
    try:
        for i in range(count.value):
            di = plist[i]
            out.append({
                "vid": di.DeviceDescriptor.idVendor,
                "pid": di.DeviceDescriptor.idProduct,
                "device_id": di.ID.DeviceID,
                "instance_id": di.ID.InstanceID,
            })
    finally:
        helper_rel_list(plist)
    return out


def find(vid, pid, timeout=30):
    t0 = time.time()
    while time.time() - t0 < timeout:
        for d in enumerate_devices():
            if d["vid"] == vid and d["pid"] == pid:
                return d
        time.sleep(0.2)
    return None


def open_device(dev, verbose=False):
    did = USB_DK_DEVICE_ID()
    ctypes.memmove(did.DeviceID, ctypes.c_wchar_p(dev["device_id"]),
                   min(len(dev["device_id"]) + 1, MAX_DEVICE_ID_LEN) * 2)
    ctypes.memmove(did.InstanceID, ctypes.c_wchar_p(dev["instance_id"]),
                   min(len(dev["instance_id"]) + 1, MAX_DEVICE_ID_LEN) * 2)
    if verbose:
        print("  open: DeviceID=%r InstanceID=%r" % (dev["device_id"], dev["instance_id"]))
    h = helper_start(ctypes.byref(did))
    if verbose:
        err = ctypes.windll.kernel32.GetLastError()
        print("  StartRedirect -> %s, GetLastError=%d (0x%x)" % (hex(h) if h else "NULL", err, err))
    INVALID = wt.HANDLE(-1).value
    if not h or h == INVALID or h == 0:
        return None
    return h


def close_device(h):
    if h:
        helper_stop(h)


def _do_transfer(h, direction, endpoint, buf_bytes, transfer_type, timeout_ms=5000):
    """direction: 'read' or 'write'. For reads, buf_bytes is length. For writes, buf_bytes is data."""
    kernel32 = ctypes.windll.kernel32

    # Setup OVERLAPPED
    class OVERLAPPED(ctypes.Structure):
        _fields_ = [
            ("Internal", ctypes.c_void_p),
            ("InternalHigh", ctypes.c_void_p),
            ("Offset", ctypes.c_uint32),
            ("OffsetHigh", ctypes.c_uint32),
            ("hEvent", wt.HANDLE),
        ]

    ov = OVERLAPPED()
    ov.hEvent = kernel32.CreateEventW(None, True, False, None)

    if direction == "write":
        length = len(buf_bytes)
        buf = (ctypes.c_ubyte * length).from_buffer_copy(buf_bytes)
    else:
        length = buf_bytes
        buf = (ctypes.c_ubyte * length)()

    req = USB_DK_TRANSFER_REQUEST()
    req.EndpointAddress = endpoint
    req.Buffer = ctypes.cast(buf, ctypes.c_void_p).value
    req.BufferLength = length
    req.TransferType = transfer_type
    req.Result = 0

    if direction == "write":
        ret = helper_write(h, ctypes.byref(req), ctypes.byref(ov))
    else:
        ret = helper_read(h, ctypes.byref(req), ctypes.byref(ov))

    if ret == TransferFailure:
        kernel32.CloseHandle(ov.hEvent)
        return (False, None, 0)

    if ret == TransferSuccessAsync:
        wait = kernel32.WaitForSingleObject(ov.hEvent, timeout_ms)
        if wait != 0:
            helper_abort(h, endpoint)
            kernel32.CloseHandle(ov.hEvent)
            return (False, None, 0)

    kernel32.CloseHandle(ov.hEvent)
    transferred = req.BufferLength  # UsbDk updates this
    if direction == "read":
        return (True, bytes(buf[:transferred]), transferred)
    return (True, None, transferred)


def write_bulk(h, endpoint, data, timeout_ms=5000):
    ok, _, n = _do_transfer(h, "write", endpoint, data, BulkTransferType, timeout_ms)
    if not ok:
        raise IOError("UsbDk write failed ep=0x%02x len=%d" % (endpoint, len(data)))
    return n


def read_bulk(h, endpoint, maxlen, timeout_ms=5000):
    ok, data, n = _do_transfer(h, "read", endpoint, maxlen, BulkTransferType, timeout_ms)
    if not ok:
        raise IOError("UsbDk read failed ep=0x%02x" % endpoint)
    return data


def control(h, bmRequestType, bRequest, wValue, wIndex, data=b'', timeout_ms=5000):
    """Vendor/class/other control transfer. For OUT, data is bytes; for IN, data is length (int)."""
    # UsbDk control: Buffer contains 8-byte setup packet followed by data (OUT) or data region (IN).
    is_in = bool(bmRequestType & 0x80)
    if is_in:
        dlen = int(data) if data else 0
    else:
        payload = data if data else b''
        dlen = len(payload)

    setup = bytes([
        bmRequestType & 0xFF,
        bRequest & 0xFF,
        wValue & 0xFF, (wValue >> 8) & 0xFF,
        wIndex & 0xFF, (wIndex >> 8) & 0xFF,
        dlen & 0xFF, (dlen >> 8) & 0xFF,
    ])

    total = 8 + dlen
    buf = (ctypes.c_ubyte * total)()
    for i, b in enumerate(setup):
        buf[i] = b
    if not is_in and dlen:
        for i, b in enumerate(payload):
            buf[8 + i] = b

    kernel32 = ctypes.windll.kernel32
    class OVERLAPPED(ctypes.Structure):
        _fields_ = [
            ("Internal", ctypes.c_void_p),
            ("InternalHigh", ctypes.c_void_p),
            ("Offset", ctypes.c_uint32),
            ("OffsetHigh", ctypes.c_uint32),
            ("hEvent", wt.HANDLE),
        ]
    ov = OVERLAPPED()
    ov.hEvent = kernel32.CreateEventW(None, True, False, None)

    req = USB_DK_TRANSFER_REQUEST()
    req.EndpointAddress = 0  # control uses EP0 - some impls want 0, some 0x80 for IN
    req.Buffer = ctypes.cast(buf, ctypes.c_void_p).value
    req.BufferLength = total
    req.TransferType = ControlTransferType
    req.Result = 0

    if is_in:
        ret = helper_read(h, ctypes.byref(req), ctypes.byref(ov))
    else:
        ret = helper_write(h, ctypes.byref(req), ctypes.byref(ov))

    if ret == TransferFailure:
        kernel32.CloseHandle(ov.hEvent)
        raise IOError("UsbDk control failed rt=0x%02x req=0x%02x" % (bmRequestType, bRequest))
    if ret == TransferSuccessAsync:
        wait = kernel32.WaitForSingleObject(ov.hEvent, timeout_ms)
        if wait != 0:
            helper_abort(h, 0)
            kernel32.CloseHandle(ov.hEvent)
            raise IOError("UsbDk control timeout")

    kernel32.CloseHandle(ov.hEvent)
    if is_in:
        return bytes(buf[8:8 + req.BufferLength - 8])
    return req.BufferLength
