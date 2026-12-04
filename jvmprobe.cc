// JVM debug probe: get threads, inspect thread data, try known commands
#include <time.h>
#include <ctime>
#include <barry/barry.h>
#include <iostream>
#include <vector>
#include <string>
#include <cstring>
#include <iomanip>
#include <fstream>
#include <arpa/inet.h>

using namespace std;
using namespace Barry;

static void hexdump(const unsigned char *data, size_t len, size_t skip = 0,
                     size_t max_bytes = 64) {
    size_t end = min(len, skip + max_bytes);
    for (size_t i = skip; i < end; i++) {
        if ((i - skip) % 16 == 0 && i > skip) cout << "\n    ";
        cout << hex << setfill('0') << setw(2) << (int)data[i] << " ";
    }
    if (end < len) cout << "... (" << dec << (len - skip) << " total)";
    cout << dec << endl;
}

int main(int argc, char *argv[])
{
    bool verbose = false;
    bool do_threads = false;
    bool do_status = false;
    bool do_console = false;
    bool do_known = false;
    uint32_t target_id = 0;
    bool has_target = false;
    string outfile;

    for (int i = 1; i < argc; i++) {
        string arg = argv[i];
        if (arg == "-v") verbose = true;
        else if (arg == "-T") do_threads = true;
        else if (arg == "-S") do_status = true;
        else if (arg == "-C") do_console = true;
        else if (arg == "-K") do_known = true;
        else if (arg == "-o" && i + 1 < argc) outfile = argv[++i];
        else if (arg == "-m" && i + 1 < argc) {
            target_id = strtoul(argv[++i], nullptr, 0);
            has_target = true;
        }
    }

    try {
        Barry::Init(verbose);

        Barry::Probe probe;
        int activeDevice = probe.FindActive(0);
        if (activeDevice == -1) {
            cerr << "No device found" << endl;
            return 1;
        }

        Barry::Controller con(probe.Get(activeDevice));
        Barry::Mode::JVMDebug jvm(con);

        jvm.Open("");
        jvm.Attach();

        jvm.Unknown01();
        jvm.Unknown02();
        jvm.Unknown03();
        jvm.Unknown04();
        jvm.Unknown05();

        JVMModulesList modules;
        jvm.GetModulesList(modules);
        cout << "Total modules: " << modules.size() << endl;

        ofstream ofs;
        if (!outfile.empty()) ofs.open(outfile);

        // Print base modules to file if requested
        if (ofs.is_open()) {
            for (auto &m : modules) {
                if (m.Name.find('-') == string::npos) {
                    char buf[256];
                    snprintf(buf, sizeof(buf), "0x%04X 0x%08X %s",
                             m.Id, m.UniqueID, m.Name.c_str());
                    ofs << buf << "\n";
                }
            }
            cout << "Modules written to " << outfile << endl;
        }

        // Try GetStatus
        if (do_status) {
            cout << "\n=== GetStatus ===" << endl;
            try {
                int status;
                bool ok = jvm.GetStatus(status);
                cout << "  Status: " << status << " (ok=" << ok << ")" << endl;
            } catch (exception &e) {
                cout << "  GetStatus ERR: " << e.what() << endl;
            }
        }

        // Try GetConsoleMessage
        if (do_console) {
            cout << "\n=== Console Messages ===" << endl;
            for (int i = 0; i < 5; i++) {
                try {
                    string msg;
                    int len = jvm.GetConsoleMessage(msg);
                    if (len > 0) {
                        cout << "  [" << i << "] " << msg << endl;
                    } else {
                        cout << "  [" << i << "] (empty)" << endl;
                        break;
                    }
                } catch (exception &e) {
                    cout << "  Console ERR: " << e.what() << endl;
                    break;
                }
            }
        }

        // Try GetThreadsList with our raw method (handle 5-byte response)
        if (do_threads) {
            cout << "\n=== Threads (raw) ===" << endl;
            try {
                // Send GetThreadsList (0x08) using RawSimpleCommand
                Data resp;
                if (jvm.RawSimpleCommand(0x08, resp)) {
                    cout << "  Response: " << resp.GetSize() << " bytes" << endl;
                    hexdump(resp.GetData(), resp.GetSize(), 4);
                } else {
                    cout << "  GetThreadsList: empty response" << endl;
                }
            } catch (exception &e) {
                cout << "  GetThreadsList ERR: " << e.what() << endl;
            }
        }

        // Try all Known working commands and report their raw responses
        if (do_known) {
            cout << "\n=== Known Commands ===" << endl;
            struct { uint8_t cmd; const char *name; } known[] = {
                {0x44, "Unknown06"}, {0x45, "Unknown07"}, {0x54, "Unknown08"},
                {0x33, "Unknown09"}, {0x46, "Unknown10"},
                {0x06, "GetStatus"},
            };
            for (auto &k : known) {
                Data resp;
                try {
                    if (jvm.RawSimpleCommand(k.cmd, resp)) {
                        cout << "  " << k.name << " (0x" << hex << (int)k.cmd << dec
                             << "): " << resp.GetSize() << "B ";
                        hexdump(resp.GetData(), resp.GetSize(), 4, 48);
                    } else {
                        cout << "  " << k.name << ": empty" << endl;
                    }
                } catch (exception &e) {
                    cout << "  " << k.name << " ERR: " << e.what() << endl;
                }
            }

            // Try per-thread query on the FIRST module's ID (which might be a valid obj ref)
            cout << "\n=== Per-ID queries on first few modules ===" << endl;
            int count = 0;
            for (auto &m : modules) {
                if (m.Name.find('-') != string::npos) continue;
                if (++count > 3) break;

                cout << "  --- " << m.Name << " (id=0x" << hex << m.Id << dec << ") ---" << endl;
                uint32_t be_id = htonl(m.Id);

                struct { uint8_t cmd; const char *name; } pcmds[] = {
                    {0x0E, "0x0E"}, {0x50, "0x50"}, {0x0D, "0x0D"},
                    {0x85, "0x85"}, {0x84, "0x84"},
                };
                for (auto &c : pcmds) {
                    Data resp;
                    try {
                        if (jvm.RawCommand(c.cmd, &be_id, sizeof(be_id), resp)) {
                            const unsigned char *d = resp.GetData();
                            size_t sz = resp.GetSize();
                            // Check if response is non-trivial (not all zeros after header)
                            bool nonzero = false;
                            for (size_t i = 6; i < sz; i++) {
                                if (d[i] != 0) { nonzero = true; break; }
                            }
                            if (nonzero) {
                                cout << "    " << c.name << ": " << sz << "B ";
                                hexdump(d, sz, 4, 32);
                            }
                        }
                    } catch (...) {}
                }
            }
        }

        // Per-module query (if target specified)
        if (has_target) {
            string name = "???";
            for (auto &m : modules) {
                if (m.Id == target_id) { name = m.Name; break; }
            }
            cout << "\n=== Query module 0x" << hex << target_id << " (" << name << ") ===" << dec << endl;
            uint32_t be_id = htonl(target_id);
            struct { uint8_t cmd; const char *name; } cmds[] = {
                {0x0E, "0x0E"}, {0x50, "0x50"}, {0x0D, "0x0D"},
                {0x85, "0x85"}, {0x84, "0x84"},
            };
            for (auto &c : cmds) {
                Data resp;
                try {
                    if (jvm.RawCommand(c.cmd, &be_id, sizeof(be_id), resp)) {
                        cout << "  " << c.name << ": " << resp.GetSize() << "B ";
                        hexdump(resp.GetData(), resp.GetSize(), 4);
                    }
                } catch (exception &e) {
                    cout << "  " << c.name << ": ERR " << e.what() << endl;
                }
            }
        }

        jvm.Detach();
        cout << "\nDone." << endl;
    }
    catch (Usb::Error &ue) {
        cerr << "Usb::Error: " << ue.what() << endl;
        return 1;
    }
    catch (Barry::Error &se) {
        cerr << "Barry::Error: " << se.what() << endl;
        return 1;
    }
    catch (exception &e) {
        cerr << "Exception: " << e.what() << endl;
        return 1;
    }

    return 0;
}
