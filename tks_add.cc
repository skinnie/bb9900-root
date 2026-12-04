// tks_add - Barry-based ADD_RECORD to the BlackBerry 9900 Trusted Key Store (db 0x7e)
//
// Builds a TKS clone record (rectype + new uniqueId + raw fields) and sends it
// via Desktop::AddRecord.  Mirrors the proven RawRecordBuilder pattern from
// perm_write.cc, but for the Trusted Key Store.
//
// Build:
//   BARRY=$HOME/.local/share/bb-timesync/barry-build/barry/src
//   g++ -o tks_add tks_add.cc \
//     -I$BARRY -L$BARRY/.libs -lbarry -Wl,-rpath,$BARRY/.libs
//
// Usage: tks_add <fields_file> <rectype_hex> <new_uid_hex>
//   fields_file  : raw field bytes of source TKS record (from after 15-byte header)
//   rectype_hex  : source record rectype (e.g. 00)
//   new_uid_hex  : new uniqueId for the clone (e.g. deadbeef)
#include <barry/barry.h>
#include <barry/m_desktop.h>
#include <fstream>
#include <iostream>
#include <vector>
#include <cstring>

using namespace Barry;
using namespace std;

class TksCloneBuilder : public Builder {
    const unsigned char *m_body;
    size_t m_bodySize;
    uint8_t m_recType;
    uint32_t m_uniqueId;
    bool m_sent;
public:
    TksCloneBuilder(const unsigned char *body, size_t bodySize,
                    uint8_t recType, uint32_t uniqueId)
        : m_body(body), m_bodySize(bodySize),
          m_recType(recType), m_uniqueId(uniqueId), m_sent(false) {}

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

    bool FetchRecord(DBData &data, const IConverter *ic) override {
        size_t off = 0;
        return BuildRecord(data, off, ic);
    }

    bool EndOfFile() const override { return m_sent; }
};

int main(int argc, char **argv)
{
    if (argc < 5) {
        cerr << "Usage: " << argv[0] << " <fields_file> <rectype_hex> <new_uid_hex> <db_name>" << endl;
        return 2;
    }
    const string fieldsPath = argv[1];
    unsigned int rectype = (unsigned int)strtoul(argv[2], NULL, 16);
    unsigned long newUid = strtoul(argv[3], NULL, 16);
    string dbName = argv[4];

    std::ifstream f(fieldsPath.c_str(), std::ios::binary);
    if (!f.is_open()) {
        cerr << "Cannot open fields file: " << fieldsPath << endl;
        return 2;
    }
    std::vector<unsigned char> buf((std::istreambuf_iterator<char>(f)),
                                   std::istreambuf_iterator<char>());
    f.close();
    const unsigned char *body = (const unsigned char *)buf.data();
    size_t bodySize = buf.size();

    cout << "tks_add: fields=%zu rectype=0x%02X newUid=0x%08lX db=%s" << endl
         << bodySize << endl << rectype << endl << newUid << endl << dbName << endl;

    try {
        Barry::Init(false);
        Barry::Probe probe;
        int activeDevice = probe.FindActive(0);
        if (activeDevice == -1) {
            cerr << "No device found" << endl;
            return 1;
        }
        Barry::Controller con(probe.Get(activeDevice));
        Barry::Mode::Desktop desktop(con);
        desktop.Open("");
        unsigned int dbId = desktop.GetDBID(dbName);
        cout << "tks_add: dbId=" << hex << dbId << dec << endl;

        TksCloneBuilder builder(body, bodySize, (uint8_t)rectype, (uint32_t)newUid);
        desktop.AddRecord(dbId, builder);
        cout << "tks_add: ADD_RECORD SUCCEEDED" << endl;
    }
    catch (exception &e) {
        cerr << "tks_add: Exception: " << e.what() << endl;
        return 1;
    }

    return 0;
}
