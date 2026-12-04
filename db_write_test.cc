// Test which databases are writable from Desktop mode
// Try SetRecord on each one with its own unmodified data
#include "src/barry.h"
#include "src/m_desktop.h"
#include "src/builder.h"
#include <iostream>
#include <iomanip>
using namespace std;
using namespace Barry;

class CaptureParser : public Parser {
public:
    DBData captured;
    bool got;
    CaptureParser() : got(false) {}
    void ParseRecord(const DBData &data, const IConverter *ic) {
        captured = data;
        got = true;
    }
};

int main()
{
    try {
        Init();
        Probe probe;
        if (probe.GetCount() == 0) { cerr << "No device" << endl; return 1; }
        Controller con(probe.Get(0));
        Mode::Desktop desktop(con);
        desktop.Open();

        const char *dbs[] = {
            "Application Permissions",
            "Policy",
            "Handheld Key Store",
            "Trusted Key Store",
            "Code Module Group Properties",
            "Certificate Summary Data",
            "Firewall Options",
            "Service Book",
            NULL
        };

        for (int i = 0; dbs[i]; i++) {
            cout << "\n--- " << dbs[i] << " ---" << endl;
            try {
                unsigned int dbId = desktop.GetDBID(dbs[i]);
                RecordStateTable rst;
                desktop.GetRecordStateTable(dbId, rst);
                cout << "  Records: " << rst.StateMap.size() << endl;
                if (rst.StateMap.empty()) continue;

                auto it = rst.StateMap.begin();
                int idx = it->first;
                cout << "  Testing write on idx=" << idx
                     << " id=0x" << hex << it->second.RecordId << dec << endl;

                CaptureParser cap;
                desktop.GetRecord(dbId, idx, cap);
                if (!cap.got) { cout << "  Read failed" << endl; continue; }

                // Try writing back unmodified data
                DBDataBuilder builder(cap.captured);
                desktop.SetRecord(dbId, idx, builder);
                cout << "  *** WRITABLE ***" << endl;
            } catch (exception &e) {
                cout << "  Error: " << e.what() << endl;
            }
        }

    } catch (exception &e) {
        cerr << "Fatal: " << e.what() << endl;
        return 1;
    }
    return 0;
}
