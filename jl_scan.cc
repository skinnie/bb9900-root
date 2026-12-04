// Scan for undocumented JL commands on the BB 9900
// Uses Barry's JavaLoader mode with RawJLCommand
#include <time.h>
#include <ctime>
#include <barry/barry.h>
#include <iostream>
#include <cstring>
#include <iomanip>

using namespace std;
using namespace Barry;

static bool is_dangerous(uint8_t cmd) {
    switch (cmd) {
        case 0x69: // ERASE
        case 0x6a: // WIPE_APPS
        case 0x6b: // WIPE_FS
        case 0x7b: // FORCE_ERASE
        case 0x8d: // GOODBYE
        case 0x91: // RESET_FACTORY
            return true;
        default:
            return false;
    }
}

static const char* known_name(uint8_t cmd) {
    switch (cmd) {
        case 0x63: return "UNKNOWN3";
        case 0x64: return "HELLO/ACK";
        case 0x65: return "HELLO_ACK";
        case 0x67: return "SET_COD_SIZE";
        case 0x68: return "SEND_DATA";
        case 0x69: return "ERASE";
        case 0x6a: return "WIPE_APPS";
        case 0x6b: return "WIPE_FS";
        case 0x6d: return "GET_DIRECTORY";
        case 0x6e: return "GET_DATA_ENTRY";
        case 0x6f: return "NOT_SUPPORTED";
        case 0x70: return "SET_UNKNOWN1";
        case 0x71: return "DEVICE_INFO";
        case 0x73: return "GET_LOG";
        case 0x74: return "GET_LOG_ENTRY";
        case 0x78: return "OS_METRICS";
        case 0x79: return "BOOTROM_METRICS";
        case 0x7b: return "FORCE_ERASE";
        case 0x7c: return "SET_TIME";
        case 0x7d: return "GET_SUBDIR_ENTRY";
        case 0x7e: return "SAVE_MODULE";
        case 0x7f: return "GET_SUBDIR";
        case 0x80: return "SET_COD_FILENAME";
        case 0x87: return "GET_SCREENSHOT";
        case 0x88: return "CLEAR_LOG";
        case 0x8d: return "GOODBYE";
        case 0x8e: return "LOG_STRACES";
        case 0x91: return "RESET_FACTORY";
        case 0x92: return "NvStoreDump?";
        default: return nullptr;
    }
}

static void hexdump(const unsigned char *data, size_t len, size_t max = 48) {
    for (size_t i = 0; i < min(len, max); i++) {
        cout << hex << setfill('0') << setw(2) << (int)data[i] << " ";
    }
    if (len > max) cout << "... (" << dec << len << " total)";
    cout << dec;
}

int main(int argc, char *argv[])
{
    bool verbose = false;
    int start_cmd = 0x60;
    int end_cmd = 0xFF;

    for (int i = 1; i < argc; i++) {
        string arg = argv[i];
        if (arg == "-v") verbose = true;
        else if (arg == "--start" && i+1 < argc) start_cmd = strtol(argv[++i], nullptr, 0);
        else if (arg == "--end" && i+1 < argc) end_cmd = strtol(argv[++i], nullptr, 0);
    }

    try {
        Barry::Init(verbose);

        Barry::Probe probe;
        int activeDevice = probe.FindActive(0);
        if (activeDevice == -1) {
            cerr << "No device" << endl;
            return 1;
        }

        Barry::Controller con(probe.Get(activeDevice));
        Barry::Mode::JavaLoader jl(con);
        jl.Open("");

        // Verify session with retry
        try {
            JLDeviceInfo info;
            jl.DeviceInfo(info);
            cout << "Device PIN: " << info.Pin.Str() << endl;
        } catch (exception &e) {
            cerr << "DeviceInfo failed (" << e.what() << "), continuing anyway" << endl;
        }

        cout << "\nScanning JL opcodes 0x" << hex << start_cmd
             << " - 0x" << end_cmd << dec << endl;
        cout << "Response codes: 0x64=ACK, 0x6f=NOT_SUP, 0x65=HELLO_ACK, 0x78=RESET_REQ" << endl;
        cout << "===========================================" << endl;

        int interesting = 0;

        for (int cmd = start_cmd; cmd <= end_cmd; cmd++) {
            if (is_dangerous(cmd)) {
                cout << "  0x" << hex << setfill('0') << setw(2) << cmd
                     << ": SKIP (dangerous)" << dec << endl;
                continue;
            }

            const char *name = known_name(cmd);

            try {
                Data resp;
                uint8_t reply = jl.RawJLCommand(cmd, &resp);

                if (reply == 0x6f) {
                    // NOT_SUPPORTED — not interesting unless it's a known command
                    if (name) {
                        cout << "  0x" << hex << setfill('0') << setw(2) << cmd
                             << ": NOT_SUP (" << name << ")" << dec << endl;
                    }
                    continue;
                }

                // Interesting! Not 0x6f
                interesting++;
                cout << "  0x" << hex << setfill('0') << setw(2) << cmd
                     << ": reply=0x" << setw(2) << (int)reply;
                if (name) cout << " (" << name << ")";
                cout << " resp_size=" << dec << resp.GetSize();
                if (resp.GetSize() > 0) {
                    cout << " data=";
                    hexdump(resp.GetData(), resp.GetSize());
                }
                cout << endl;

            } catch (exception &e) {
                cout << "  0x" << hex << setfill('0') << setw(2) << cmd
                     << ": EXCEPTION: " << e.what() << dec << endl;
            }
        }

        cout << "\n" << interesting << " interesting responses found." << endl;

    } catch (Usb::Error &ue) {
        cerr << "USB Error: " << ue.what() << endl;
        return 1;
    } catch (exception &e) {
        cerr << "Error: " << e.what() << endl;
        return 1;
    }

    return 0;
}
