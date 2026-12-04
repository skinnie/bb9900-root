// Test: write ORIGINAL (unmodified) data back to record 0x1
// If this also fails with error 2, the database is write-protected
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

int main(int argc, char *argv[])
{
    bool do_delete = (argc > 1 && string(argv[1]) == "--delete");
    bool do_add = (argc > 1 && string(argv[1]) == "--add");

    try {
        Init();
        Probe probe;
        if (probe.GetCount() == 0) { cerr << "No device" << endl; return 1; }
        Controller con(probe.Get(0));
        Mode::Desktop desktop(con);
        desktop.Open();
        cout << "Desktop open" << endl;

        unsigned int dbId = desktop.GetDBID("Application Permissions");
        RecordStateTable rst;
        desktop.GetRecordStateTable(dbId, rst);

        int idx = -1;
        for (auto &p : rst.StateMap) {
            if (p.second.RecordId == 0x1) idx = p.first;
        }
        if (idx < 0) { cerr << "Record 0x1 not found" << endl; return 1; }
        cout << "Target idx=" << idx << endl;

        // Read the record
        CaptureParser cap;
        desktop.GetRecord(dbId, idx, cap);
        if (!cap.got) { cerr << "No data" << endl; return 1; }
        cout << "Read OK (" << (cap.captured.GetData().GetSize() - cap.captured.GetOffset()) << " bytes)" << endl;

        if (do_delete) {
            cout << "Attempting DELETE..." << endl;
            desktop.DeleteRecord(dbId, idx);
            cout << "Delete returned (may or may not have worked)" << endl;

            // Re-read state table
            rst.StateMap.clear();
            desktop.GetRecordStateTable(dbId, rst);
            cout << "After delete: " << rst.StateMap.size() << " records" << endl;
            for (auto &p : rst.StateMap)
                cout << "  idx=" << p.first << " id=0x" << hex << p.second.RecordId << dec << endl;
            return 0;
        }

        if (do_add) {
            // Modify field 3 and 6 then AddRecord (instead of SetRecord)
            Data &mutable_data = cap.captured.UseData();
            unsigned char *buf = mutable_data.GetBuffer();
            size_t off = cap.captured.GetOffset();

            for (size_t i = off; i + 6 < mutable_data.GetSize(); i++) {
                if (buf[i] == 0x04 && buf[i+1] == 0x00 && buf[i+2] == 0x03) {
                    buf[i+3] = 0xff; buf[i+4] = 0xff; buf[i+5] = 0xff; buf[i+6] = 0x3f;
                    cout << "Field 3 patched" << endl;
                }
            }
            for (size_t i = off; i + 10 < mutable_data.GetSize(); i++) {
                if (buf[i] == 0x08 && buf[i+1] == 0x00 && buf[i+2] == 0x06) {
                    buf[i+5] = 0xc0; buf[i+6] = 0x73;
                    buf[i+7] = 0xff; buf[i+8] = 0xff;
                    buf[i+9] = 0xff; buf[i+10]= 0x3f;
                    cout << "Field 6 patched" << endl;
                }
            }
            mutable_data.ReleaseBuffer();

            cout << "Attempting AddRecord..." << endl;
            DBDataBuilder builder(cap.captured);
            desktop.AddRecord(dbId, builder);
            cout << "*** AddRecord returned ***" << endl;
            return 0;
        }

        // Default: try SetRecord with UNMODIFIED data
        cout << "Attempting SetRecord with original data..." << endl;
        DBDataBuilder builder(cap.captured);
        desktop.SetRecord(dbId, idx, builder);
        cout << "*** SetRecord OK ***" << endl;

    } catch (exception &e) {
        cerr << "Error: " << e.what() << endl;
        return 1;
    }
    return 0;
}
