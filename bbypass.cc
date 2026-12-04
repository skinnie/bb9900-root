// bbypass: Open RIM Bypass mode on BB, send BbDevMgr commands
#include <ctime>
#include <barry/barry.h>
#include <iostream>
#include <iomanip>
#include <cstring>
#include <unistd.h>

using namespace std;
using namespace Barry;

class BypassController : public Controller {
public:
    BypassController(const ProbeResult &pr) : Controller(pr) {}
    uint16_t DoSelectMode() { return SelectMode(Bypass); }
    SocketHandle DoOpenSocket(uint16_t s) { return OpenSocket(s, ""); }
};

static void hexdump(const unsigned char *data, size_t len) {
    for (size_t i = 0; i < len; i++) {
        if (i > 0 && (i % 16) == 0) cout << endl;
        cout << hex << setfill('0') << setw(2) << (int)data[i] << " ";
    }
    cout << dec << endl;
}

int main(int argc, char *argv[])
{
    uint32_t pin = 0;
    bool verbose = false;
    int opt;
    while ((opt = getopt(argc, argv, "p:v")) != -1) {
        switch (opt) {
        case 'p': pin = strtoul(optarg, NULL, 16); break;
        case 'v': verbose = true; break;
        }
    }

    try {
        Barry::Init(verbose);
        Barry::Probe probe;
        int dev = probe.FindActive(pin);
        if (dev == -1) { cerr << "No device" << endl; return 1; }

        BypassController con(probe.Get(dev));

        cout << "Selecting RIM Bypass mode..." << endl;
        uint16_t socket = con.DoSelectMode();
        cout << "Bypass mode selected, socket=" << socket << endl;

        SocketHandle sh = con.DoOpenSocket(socket);
        cout << "Socket opened" << endl;

        // Send INFO_REQUEST (cmd=0x01)
        {
            unsigned char buf[] = { 0x01 };
            Data req(buf, sizeof(buf));
            Data resp;
            cout << "\n=== INFO_REQUEST (0x01) ===" << endl;
            try {
                sh->Send(req, resp);
                cout << "Response: " << resp.GetSize() << " bytes" << endl;
                if (resp.GetSize() > 0) hexdump(resp.GetData(), resp.GetSize());
            } catch (std::exception &e) {
                cout << "Error: " << e.what() << endl;
            }
        }

        // Send QUERY_INFO_REQUEST (cmd=0x12)
        {
            unsigned char buf[] = { 0x12 };
            Data req(buf, sizeof(buf));
            Data resp;
            cout << "\n=== QUERY_INFO_REQUEST (0x12) ===" << endl;
            try {
                sh->Send(req, resp);
                cout << "Response: " << resp.GetSize() << " bytes" << endl;
                if (resp.GetSize() > 0) hexdump(resp.GetData(), resp.GetSize());
            } catch (std::exception &e) {
                cout << "Error: " << e.what() << endl;
            }
        }

        // Send bare CHANNEL_OPEN (cmd=0x03, channel_id=0xFF)
        {
            unsigned char buf[] = { 0x03, 0xFF };
            Data req(buf, sizeof(buf));
            Data resp;
            cout << "\n=== CHANNEL_OPEN (0x03, ch=0xFF, bare) ===" << endl;
            try {
                sh->Send(req, resp);
                cout << "Response: " << resp.GetSize() << " bytes" << endl;
                if (resp.GetSize() > 0) hexdump(resp.GetData(), resp.GetSize());

                // If we got OPEN_ACK (0x04), try sending JAVADIAG commands
                if (resp.GetSize() > 0 && resp.GetData()[0] == 0x04) {
                    cout << "CHANNEL_OPEN ACK received!" << endl;

                    // Try JAVADIAG_DUMP READ (0x93, sub=0x00, prop=0x32)
                    unsigned char jd[] = { 0x93, 0x00, 0x32, 0x00, 0x00, 0x00 };
                    Data jreq(jd, sizeof(jd));
                    Data jresp;
                    cout << "\n=== JAVADIAG_DUMP READ NVS 0x32 ===" << endl;
                    try {
                        sh->Send(jreq, jresp);
                        cout << "Response: " << jresp.GetSize() << " bytes" << endl;
                        if (jresp.GetSize() > 0) hexdump(jresp.GetData(), jresp.GetSize());
                    } catch (std::exception &e) {
                        cout << "Error: " << e.what() << endl;
                    }
                }
            } catch (std::exception &e) {
                cout << "Error: " << e.what() << endl;
            }
        }

        // Also try sending JAVADIAG_DUMP directly (without CHANNEL_OPEN)
        {
            unsigned char buf[] = { 0x93, 0x00, 0x32, 0x00, 0x00, 0x00 };
            Data req(buf, sizeof(buf));
            Data resp;
            cout << "\n=== JAVADIAG_DUMP direct (0x93 0x00 0x32) ===" << endl;
            try {
                sh->Send(req, resp);
                cout << "Response: " << resp.GetSize() << " bytes" << endl;
                if (resp.GetSize() > 0) hexdump(resp.GetData(), resp.GetSize());
            } catch (std::exception &e) {
                cout << "Error: " << e.what() << endl;
            }
        }

        // Try NVS_REQUEST (0x92) used by JL
        {
            unsigned char buf[] = { 0x92 };
            Data req(buf, sizeof(buf));
            Data resp;
            cout << "\n=== NVS_REQUEST (0x92) ===" << endl;
            try {
                sh->Send(req, resp);
                cout << "Response: " << resp.GetSize() << " bytes" << endl;
                if (resp.GetSize() > 0) hexdump(resp.GetData(), resp.GetSize());
            } catch (std::exception &e) {
                cout << "Error: " << e.what() << endl;
            }
        }

        cout << "\nDone." << endl;
    }
    catch (Usb::Error &e) {
        cerr << "USB Error: " << e.what() << endl;
        return 1;
    }
    catch (Barry::Error &e) {
        cerr << "Barry Error: " << e.what() << endl;
        return 1;
    }
    catch (std::exception &e) {
        cerr << "Error: " << e.what() << endl;
        return 1;
    }
    return 0;
}
