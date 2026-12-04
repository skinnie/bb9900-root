// Persistent JVM Debug session: scan all commands, try memory read/write
#include "src/barry.h"
#include "src/m_jvmdebug.h"
#include <iostream>
#include <iomanip>
#include <cstring>
#include <unistd.h>
#include <arpa/inet.h>
using namespace std;
using namespace Barry;

void hexdump(const unsigned char *d, size_t len, size_t maxlines = 4) {
    for (size_t i = 0; i < len && i/16 < maxlines; i++) {
        if (i % 16 == 0) cout << "    " << hex << setw(4) << setfill('0') << i << ": ";
        cout << hex << setw(2) << setfill('0') << (unsigned)d[i] << " ";
        if (i % 16 == 15 || i == len - 1) cout << endl;
    }
    if (len > maxlines * 16) cout << "    ... (" << dec << len << " bytes total)" << endl;
}

int main(int argc, char *argv[])
{
    string action = argc > 1 ? argv[1] : "scan";

    try {
        Init();
        Probe probe;
        if (probe.GetCount() == 0) { cerr << "No device" << endl; return 1; }
        Controller con(probe.Get(0));
        Mode::JVMDebug jvm(con);
        jvm.Open();
        jvm.Attach();
        jvm.Unknown01();
        jvm.Unknown02();
        jvm.Unknown03();
        jvm.Unknown04();
        jvm.Unknown05();
        cout << "JVMDebug opened + attached + init" << endl;

        if (action == "scan") {
            // Full scan of all 256 opcodes as simple commands
            cout << "\n=== Simple command scan ===" << endl;
            for (int cmd = 0; cmd < 256; cmd++) {
                if (cmd == 0x02) continue;  // skip Go
                if (cmd == 0x03) continue;  // skip Stop (blocks)
                Data response;
                cout << "0x" << hex << setw(2) << setfill('0') << cmd << ": " << flush;
                try {
                    bool got = jvm.RawSimpleCommand((uint8_t)cmd, response);
                    if (!got) {
                        cout << "no response" << endl;
                    } else {
                        cout << dec << response.GetSize() << " bytes" << endl;
                        if (response.GetSize() > 0)
                            hexdump(response.GetData(), response.GetSize());
                    }
                } catch (std::exception &e) {
                    string err = e.what();
                    if (err.find("Timeout") != string::npos)
                        cout << "TIMEOUT" << endl;
                    else
                        cout << "ERR: " << err << endl;
                }
            }

            // Also scan with 4-byte parameter (module id = 1 for net_rim_app_manager)
            cout << "\n=== Parameterized scan (param=0x00000001) ===" << endl;
            for (int cmd = 0; cmd < 256; cmd++) {
                if (cmd == 0x02 || cmd == 0x03) continue;
                uint32_t param = htonl(1);  // big-endian 1
                Data response;
                cout << "0x" << hex << setw(2) << setfill('0') << cmd << ": " << flush;
                try {
                    bool got = jvm.RawCommand((uint8_t)cmd, &param, 4, response);
                    if (!got) {
                        cout << "no response" << endl;
                    } else {
                        cout << dec << response.GetSize() << " bytes" << endl;
                        if (response.GetSize() > 0 && response.GetSize() != 844)
                            hexdump(response.GetData(), response.GetSize());
                    }
                } catch (std::exception &e) {
                    string err = e.what();
                    if (err.find("Timeout") != string::npos)
                        cout << "TIMEOUT" << endl;
                    else
                        cout << "ERR: " << err << endl;
                }
            }
        }
        else if (action == "threads") {
            JVMThreadsList threads;
            jvm.GetThreadsList(threads);
            cout << "Threads: " << threads.size() << endl;
            for (auto &t : threads) {
                cout << "  0x" << hex << t.Id << " " << dec
                     << (t.Unknown01 ? "run" : "wait")
                     << " status=0x" << hex << t.Unknown02 << endl;
            }
        }
        else if (action == "rawmulti") {
            // Send multiple commands in sequence to explore multi-step protocols
            // Try: 0x0e with param (got 9 bytes before), then read more
            uint32_t param = htonl(0xba); // nvshack module
            Data response;

            cout << "=== 0x0e with nvshack (0xba) ===" << endl;
            if (jvm.RawCommand(0x0e, &param, 4, response)) {
                cout << "Response: " << response.GetSize() << " bytes" << endl;
                hexdump(response.GetData(), response.GetSize(), 8);
            }

            cout << "\n=== 0x0d with nvshack (0xba) ===" << endl;
            param = htonl(0xba);
            if (jvm.RawCommand(0x0d, &param, 4, response)) {
                cout << "Response: " << response.GetSize() << " bytes" << endl;
                hexdump(response.GetData(), response.GetSize(), 8);
            }

            cout << "\n=== 0x84 with nvshack (0xba) ===" << endl;
            param = htonl(0xba);
            if (jvm.RawCommand(0x84, &param, 4, response)) {
                cout << "Response: " << response.GetSize() << " bytes" << endl;
                hexdump(response.GetData(), response.GetSize(), 8);
            }

            cout << "\n=== 0x85 with nvshack (0xba) ===" << endl;
            param = htonl(0xba);
            if (jvm.RawCommand(0x85, &param, 4, response)) {
                cout << "Response: " << response.GetSize() << " bytes" << endl;
                hexdump(response.GetData(), response.GetSize(), 8);
            }

            // Try 8-byte params (address + length?)
            cout << "\n=== 0x0e with 8-byte param (addr 0x004cd000, len 0x40) ===" << endl;
            uint8_t param8[8];
            uint32_t a = htonl(0x004cd000), len32 = htonl(0x40);
            memcpy(param8, &a, 4); memcpy(param8+4, &len32, 4);
            if (jvm.RawCommand(0x0e, param8, 8, response)) {
                cout << "Response: " << response.GetSize() << " bytes" << endl;
                hexdump(response.GetData(), response.GetSize(), 8);
            }

            // Try 0x93 with various params
            for (uint32_t p : {0u, 1u, 0x32u, 0x33u, 0xFFu}) {
                param = htonl(p);
                cout << "\n=== 0x93 param=0x" << hex << p << " ===" << dec << endl;
                if (jvm.RawCommand(0x93, &param, 4, response)) {
                    cout << "Response: " << response.GetSize() << " bytes" << endl;
                    hexdump(response.GetData(), response.GetSize(), 8);
                }
            }
        }

    } catch (exception &e) {
        cerr << "Error: " << e.what() << endl;
        return 1;
    }
    return 0;
}
