// tks_add_verify - ADD_RECORD into TKS then read state table via Barry (with dirty reconnect).
//
// Build:
//   BARRY=/home/skinnie/.local/share/bb-timesync/barry-build/barry
//   g++ -w -o tks_add_verify tks_add_verify.cc -I$BARRY -L$BARRY/src/.libs -lbarry -Wl,-rpath,$BARRY/src/.libs
//
// Usage: tks_add_verify <fields_file> <rectype_hex> <new_uid_hex> <db_name>
#include <barry/barry.h>
#include <barry/m_desktop.h>
#include <barry/connector.h>
#include <fstream>
#include <iostream>
#include <vector>
#include <cstring>
using namespace Barry;
using namespace std;

class TksCloneBuilder : public Builder {
    const unsigned char *m_body; size_t m_bodySize; uint8_t m_recType; uint32_t m_uniqueId; bool m_sent;
public:
    TksCloneBuilder(const unsigned char *body, size_t bodySize, uint8_t recType, uint32_t uniqueId)
        : m_body(body), m_bodySize(bodySize), m_recType(recType), m_uniqueId(uniqueId), m_sent(false) {}
    bool BuildRecord(DBData &data, size_t &offset, const IConverter *ic) override {
        if (m_sent) return false;
        m_sent = true;
        data.SetVersion(DBData::REC_VERSION_1);
        data.SetDBName("Trusted Key Store");
        data.SetIds(m_recType, m_uniqueId);
        data.SetOffset(offset);
        size_t total = offset + m_bodySize;
        unsigned char *buf = data.UseData().GetBuffer(total);
        memcpy(buf + offset, m_body, m_bodySize);
        data.UseData().ReleaseBuffer(total);
        return true;
    }
    bool FetchRecord(DBData &data, const IConverter *ic) override { size_t off = 0; return BuildRecord(data, off, ic); }
    bool EndOfFile() const override { return m_sent; }
};

int main(int argc, char **argv)
{
    if (argc < 5) { cerr << "Usage: " << argv[0] << " <fields_file> <rectype_hex> <new_uid_hex> <db_name>" << endl; return 2; }
    string fieldsPath = argv[1];
    unsigned int rectype = (unsigned int)strtoul(argv[2], NULL, 16);
    unsigned long newUid = strtoul(argv[3], NULL, 16);
    string dbName = argv[4];

    ifstream f(fieldsPath.c_str(), ios::binary);
    vector<unsigned char> buf((istreambuf_iterator<char>(f)), istreambuf_iterator<char>());
    f.close();

    try {
        Barry::Init(false);
        Barry::Probe probe;
        int activeDevice = probe.FindActive(0);
        if (activeDevice == -1) { cerr << "No device found" << endl; return 1; }

        SocketRoutingQueue *router = new SocketRoutingQueue;
        router->SpinoffSimpleReadThread();
        DesktopConnector connector("", "UTF-8", probe.Get(activeDevice), router, 10000);
        if (!connector.Connect()) { cerr << "Connect failed" << endl; return 1; }

        Mode::Desktop &desktop = connector.GetDesktop();
        unsigned int dbId = desktop.GetDBID(dbName);
        cout << "dbId=" << hex << dbId << dec << endl;

        TksCloneBuilder builder(buf.data(), buf.size(), (uint8_t)rectype, (uint32_t)newUid);
        desktop.AddRecord(dbId, builder);
        cout << "ADD SUCCEEDED" << endl;

        // dirty reconnect to refresh state table
        connector.RequireDirtyReconnect();
        if (!connector.ReconnectForDirtyFlags()) {
            cout << "dirty reconnect failed (continuing)" << endl;
        } else {
            cout << "dirty reconnect OK" << endl;
        }

        RecordStateTable state;
        desktop.GetRecordStateTable(dbId, state);
        cout << "state table size: " << state.StateMap.size() << endl;
        bool found = false;
        for (RecordStateTable::StateMapType::const_iterator it = state.StateMap.begin(); it != state.StateMap.end(); ++it) {
            if (it->second.RecordId == (uint32_t)newUid) {
                found = true;
                cout << "FOUND new record at index " << it->second.Index << " uid=0x" << hex << it->second.RecordId << dec << endl;
            }
        }
        if (!found) {
            cout << "NEW RECORD NOT FOUND in state table after dirty reconnect" << endl;
        }
    }
    catch (exception &e) {
        cerr << "Exception: " << e.what() << endl;
        return 1;
    }
    return 0;
}
