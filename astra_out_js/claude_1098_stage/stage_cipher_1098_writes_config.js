// 1098 cipher-stage write config (generated; target=m1m2, final_sha256=eea307e4ce200ceb2de36725b62418c7a86d3602d9af127bd54e3fd392007892)
// Placeholders @@CP<page>@@ / @@DP<page>@@ = calibrated runtime page bases.
// Payload only; leak/gadget/KGSL/syscall primitives are 342-specific (@@1098_TODO_LEAK@@).
// ORDER: 1) read donor operands (DONORS1098) BEFORE any write; 2) prechecks; 3) W1098 writes;
//        4) write donor values into DONORS1098 holes; 5) flush modified pages.
var W1098 = [
  [@@CP1@@+0x2a8, "a26531", "connstate:read-tramp"], // connstate:read-tramp (file 0x1118 len 3)
  [@@CP1@@+0x3be, "a21230", "connstate:write-tramp"], // connstate:write-tramp (file 0x122e len 3)
  [@@CP1@@+0x56f, "17dda2fd2c", "getKeyEx SSL->keyex_ssl cave"], // getKeyEx SSL->keyex_ssl cave (file 0x13df len 5)
  [@@CP2@@+0x12a, "a2d61f", "clientHello splice->cave_ext"], // clientHello splice->cave_ext (file 0x1f9a len 3)
  [@@CP2@@+0x542, "cdcdcdcc", "verifyCert-caller-skip"], // verifyCert-caller-skip (file 0x23b2 len 4)
  [@@CP2@@+0x5ef, "08", "serverKeyExchange maxStack 7->8"], // serverKeyExchange maxStack 7->8 (file 0x245f len 1)
  [@@CP2@@+0x610, "bb1b", "SKE tableswitch targets[1]->cave_ske"], // SKE tableswitch targets[1]->cave_ske (file 0x2480 len 2)
  [@@CP4@@+0x100, "1f6714de9c58429f3942d951403b24267a080a401271402400080a401271403b24057a080a401271403b24037a080a401271403b080a402c714042233bde7ba10940241d080a40127140260001ff00080a402c71402600010000080a40127140240a080a401271402404080a401271402402080a401271402417080a40127140240d080a401271402406080a401271402404080a401271402601040000080a401271402603040000080a40127140240b080a401271402402080a401271402600010000080a401271a2abdf4001", "cave_ske"], // cave_ske (file 0x3f70 len 205)
  [@@CP4@@+0x1cf, "01cd4001", "cave_ske"], // cave_ske (file 0x403f len 4)
  [@@CP4@@+0x1d5, "01cd4001", "cave_ske"], // cave_ske (file 0x4045 len 4)
  [@@CP4@@+0x1db, "01cd4001", "cave_ske"], // cave_ske (file 0x404b len 4)
  [@@CP4@@+0x1e1, "014f39a50258404201", "cave_ske"], // cave_ske (file 0x4051 len 9)
  [@@CP4@@+0x1ec, "02b9031ecfb9", "cave_ske"], // cave_ske (file 0x405c len 6)
  [@@CP4@@+0x1f4, "cf2407a502cf24002445b2cf24012443b2cf24022432b2cf24032435b2cf24042436b2cf24052452b2cf24062431b2060184ba020603822b02593fb90323cf43420603d634035f07a2f0e76d155e0037722627c0ffff94052401a11d37722623c0ffff94052401a1103772263c00000094052403a1033772a23d1e6d07210037722627c0ffff94052401a11d37722623c0ffff94052401a1103772263c00000094052403a1033772a2d9d23fa74f23503a39990f3f3aaf723894032c18780301a1ef2318e140e240ffffffff5f41ffff2726f14f0548ee005900000c03060ea2ff7e40de24930640de0ca00db90746cf671a0607de62021b40de102402941b40de7c57b9020fcfb90a28cf41060a235102671a06020915031b40de381b", "generateEncryptor-body"], // generateEncryptor-body (file 0x4064 len 285)
  [@@CP4@@+0x32a, "f14f05483a011900001403080ea2627d", "readTag-entry-tramp"], // readTag-entry-tramp (file 0x419a len 16)
  [@@CP4@@+0x360, "f14f0948b2005900001503080ea2527f3b24187a47193119a5024915330923331523240808", "write-handler-output-half"], // write-handler-output-half (file 0x41d0 len 37)
  [@@CP4@@+0x389, "330e23331524083b08", "write-handler-output-half"], // write-handler-output-half (file 0x41f9 len 9)
  [@@CP4@@+0x396, "331223331524083b7a241008", "write-handler-output-half"], // write-handler-output-half (file 0x4206 len 12)
  [@@CP4@@+0x3a6, "3309240b311924088e71b23309240c311971b2671833092408240501", "write-handler-output-half"], // write-handler-output-half (file 0x4216 len 28)
  [@@CP4@@+0x3c4, "046718331523311901", "write-handler-output-half"], // write-handler-output-half (file 0x4234 len 9)
  [@@CP4@@+0x3cf, "041f40de302404943140b90203cf3f6300dec0930641de0ca10441de1006028f0802de8d403f6300dec0930641de1ca10441de20de89a28bd040de10a2b5cf40de302404943140b90203cf3f6300dec0930641de10a10441de0c06028f0802de91403f6300dec0930641de20a10441de1cde89a23acf40de10a262ce", "connstate:read-cave"], // connstate:read-cave (file 0x423f len 124)
  [@@CP4@@+0x45f, "a23ffe3f631cde3024049108413a3309a25c093f631cde7c490b3f631cde78de10490c2410a502490d330c23330d23240408", "write-handler-crypto-half"], // write-handler-crypto-half (file 0x42cf len 50)
  [@@CP4@@+0x495, "330923330d2404240808", "write-handler-crypto-half"], // write-handler-crypto-half (file 0x4305 len 10)
  [@@CP4@@+0x4a3, "330d240f2402b23ba502490e413a330e233b08", "write-handler-crypto-half"], // write-handler-crypto-half (file 0x4313 len 19)
  [@@CP4@@+0x4ba, "330b330d330e071503612410a50249162410a5024910330b3316233310230402e606052410a5024913330d23331323240c08", "write-handler-crypto-half"], // write-handler-crypto-half (file 0x432a len 50)
  [@@CP4@@+0x4f0, "3313240f2cb22410a5024914330b3313233314230402e606053b240f7a24048e4717241031177e24107a24107a47183118a5024911330923331123240d08", "write-handler-crypto-half"], // write-handler-crypto-half (file 0x4360 len 62)
  [@@CP4@@+0x532, "330e23331124103b08", "write-handler-crypto-half"], // write-handler-crypto-half (file 0x43a2 len 9)
  [@@CP4@@+0x53f, "3311311824097c2468b23311311824037c3b24038a24108e71b23311311824027c3b24038a24088e71b2331131182c7c3b24038a71b22410a5024912331033113312070c424123471a311a241099163312311a3312311aac3314311aac88b2781a01a1e6a2ccfd3772262fc0ffff910d3772262bc0ffff9104a286fc6d155e002401a2e81a", "keyex-gcm-cave"], // keyex-gcm-cave (file 0x43af len 133)
  [@@CP4@@+0x93e, "a2327a", "read-trampoline->splice"], // read-trampoline->splice (file 0x47ae len 3)
  [@@CP4@@+0xce1, "1c0508", "write-header(maxLocals28,maxStack8)"], // write-header(maxLocals28,maxStack8) (file 0x4b51 len 3)
  [@@CP4@@+0xdc8, "a299f6", "write-trampoline->write1"], // write-trampoline->write1 (file 0x4c38 len 3)
  [@@CP5@@+0x31f, "2496", "generateDecryptor-GCM-safe(MAClen==0->NullDecryptor)"], // generateDecryptor-GCM-safe(MAClen==0->NullDecryptor) (file 0x518f len 2)
  [@@CP5@@+0x377, "a25eefcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc", "generateEncryptor-entry-tramp"], // generateEncryptor-entry-tramp (file 0x51e7 len 58)
  [@@CP5@@+0xe63, "23004128682ade41412404de65412402de454123de51412410de49412410de4da2e6004072252fc0910b4072252bc09104a28a00a2cdff4072252fc0910b4072252bc09104a29b01a27401", "routing:cave2"], // routing:cave2 (file 0x5cd3 len 75)
  [@@CP6@@+0x1e, "7cfe", "switch-default:getConnectionState2"], // switch-default:getConnectionState2 (file 0x5e8e len 2)
  [@@CP6@@+0x44, "412420de5941282c32de55", "getConnectionState MAC default->SHA256 (maclen32, de55 name)"], // getConnectionState MAC default->SHA256 (maclen32, de55 name) (file 0x5eb4 len 11)
  [@@CP6@@+0xa3, "17dda200e5", "getKeyEx TLS->keyex_tls cave"], // getKeyEx TLS->keyex_tls cave (file 0x5f13 len 5)
  [@@CP6@@+0x287, "f14f054870001100000a03050e41a7502410a5025923523c3a9b04a25f003f40233304230402e606053a3c7c533d24109d0424105323543e3d9915413c3e7a413c3e7aac33043eac88b2780701a1e9240f4708403108ac25ff00842c7a47094031083109b231092500019b0a7808ff3108240c99df780510a29eff1f", "CTR-body"], // CTR-body (file 0x60f7 len 124)
  [@@CP6@@+0x3ed, "2d05100068321bcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc", "getPriority stub->int[4]@.cod0x3268 + cc pad to 0x6294"], // getPriority stub->int[4]@.cod0x3268 + cc pad to 0x6294 (file 0x625d len 55)
  [@@CP7@@+0x138, "070109", "clientKeyExchange maxStack 2->9"], // clientKeyExchange maxStack 2->9 (file 0x6fa8 len 3)
  [@@CP7@@+0x158, "54", "CKE lookupswitch key1->EC arm 0x701c"], // CKE lookupswitch key1->EC arm 0x701c (file 0x6fc8 len 1)
  [@@CP7@@+0x1ac, "a24c4e", "clientKeyExchange EC arm->cave_cke"], // clientKeyExchange EC arm->cave_cke (file 0x701c len 3)
  [@@CP7@@+0x7da, "8c", "getCipherSuites ishr"], // getCipherSuites ishr (file 0x764a len 1)
  [@@CP7@@+0xa00, "9c", "TLSP_hash.getBytes(byte[],off,len)@0x7870: ifle(9e)->iflt(9c)"], // TLSP_hash.getBytes(byte[],off,len)@0x7870: ifle(9e)->iflt(9c) (file 0x7870 len 1)
  [@@CP7@@+0xa61, "9c", "TLSP_hash.xorBytes(byte[],off,len)@0x78d1: ifle(9e)->iflt(9c)"], // TLSP_hash.xorBytes(byte[],off,len)@0x78d1: ifle(9e)->iflt(9c) (file 0x78d1 len 1)
  [@@CP11@@+0xff9, "b9", "cave_cke"], // cave_cke (file 0xbe69 len 1)
  [@@CP11@@+0xffc, "cf060189", "cave_cke"], // cave_cke (file 0xbe6c len 4)
  [@@CP12@@+0x0, "4b015842241001", "cave_cke"], // cave_cke (file 0xbe70 len 7)
  [@@CP12@@+0x9, "024223080a402c71b9031ecfb9", "cave_cke"], // cave_cke (file 0xbe79 len 13)
  [@@CP12@@+0x18, "cf2407a502cf24002445b2cf24012443b2cf24022432b2cf24032435b2cf24042436b2cf24052452b2cf24062431b2060184ba020603822b0259b90321cf430603802f02490533050403f92e016707c203232308072aa73949063f33065f0a33050403e72e01230403e831024906423306a701", "cave_cke"], // cave_cke (file 0xbe88 len 115)
  [@@CP12@@+0x8d, "0242330601", "cave_cke"], // cave_cke (file 0xbefd len 5)
  [@@CP12@@+0x94, "023f42de751f40a7503a24187c513f631bde805a3f631bde78de1049062410a502490a2410a50249093305330a233309230402e606052410a502490d330623330d23240408", "readTag-body"], // readTag-body (file 0xbf04 len 69)
  [@@CP12@@+0xdd, "4023330d2404240808", "readTag-body"], // readTag-body (file 0xbf4d len 9)
  [@@CP12@@+0xea, "330d240f2cb22410a502490e3305330d23330e230402e606053b240f7a24048e4708241031087e24107a24107a543ea502490b3f63054708330b2404310824188e71b2330b2405310824108e71b2330b2406310824088e71b2330b2407310871b23f630823330b2408240308", "readTag-body"], // readTag-body (file 0xbf5a len 108)
  [@@CP12@@+0x15a, "330b240b3b24088e71b2330b240c3b71b2402408330b24103b08", "readTag-body"], // readTag-body (file 0xbfca len 26)
  [@@CP12@@+0x178, "330b3e24097c2468b2330b3e24037c3b24038a24108e71b2330b3e24027c3b24038a24088e71b2330b3e2c7c3b24038a71b22410a502490c3309330b330c070c424123533d24109912413d330c3dac330e3dac88b2780601a1eb1f40a7502352413c23b27805013c24109bf523513b3a9b04a2d4002352413c413cac403b3c7aac88b27805013c24109bed2410a502490623470933063109413109acb2780901310924109bef2410a50249072347083f310824038cac25ff0084240731082407847c8c2c84931d2347093307310933073109ac33063109ac88b2780901310924109be823470a23470933063109ac25ff0084470b33063109310b2c8c310a24078a86b2310b2c84470a780901310924109bd8310a930d330623330623ac25e10088b278080131082580009b8423470941310933073109acb2780901310924109bef780410a229ff1f40a7503a24187c513b9a04a2a2002410a50249143f403314070ca64123471123471231122410991a311133143112ac403a24107c31127aac88864711781201a1e231119304a268003f631bde805a3f631bde78de1049062410a5024907330623330723240408", "readOpen-body"], // readOpen-body (file 0xbfe8 len 430)
  [@@CP12@@+0x32a, "402333072404240808", "readOpen-body"], // readOpen-body (file 0xc19a len 9)
  [@@CP12@@+0x337, "3307240f2402b23ba50249084024083308233b08", "readOpen-body"], // readOpen-body (file 0xc1a7 len 20)
  [@@CP12@@+0x34f, "3305330733080715036133082340233b08", "readOpen-body"], // readOpen-body (file 0xc1bf len 17)
  [@@CP12@@+0x364, "3f3f63052c7a5f053b1824ff183f631bde302404910c45330801", "read-splice-cave"], // read-splice-cave (file 0xc1d4 len 26)
  [@@CP12@@+0x380, "0250a2c3853f33083f070cdc41503a9a04a2ec863a54a28b86", "read-splice-cave"], // read-splice-cave (file 0xc1f0 len 25)
  [@@DP3@@+0x71c, "060024d8534841323536", "item4 SHA256 digest-name literal (ldc 0x322c)"], // item4 SHA256 digest-name literal (ldc 0x322c) (file 0x3228 len 10)
  [@@DP3@@+0x75c, "27c0000023c000003c0000002f000000", "item1 getPriority suite int[4] @.cod0x3268"], // item1 getPriority suite int[4] @.cod0x3268 (file 0x3268 len 16)
];
// prechecks: [tokenAddr, hexBytes, label]; skip relative byte indices listed in SKIP1098
var PRE1098 = [
  // connstate:read-tramp @ file 0x1118: skip_rel=[]
  [@@CP1@@+0x2a8, "40de10", "connstate:read-tramp"],
  // connstate:write-tramp @ file 0x122e: skip_rel=[]
  [@@CP1@@+0x3be, "40de10", "connstate:write-tramp"],
  // getKeyEx SSL->keyex_ssl cave @ file 0x13df: skip_rel=[]
  [@@CP1@@+0x56f, "16dd6d0721", "getKeyEx SSL->keyex_ssl cave"],
  // clientHello splice->cave_ext @ file 0x1f9a: skip_rel=[]
  [@@CP2@@+0x12a, "671893", "clientHello splice->cave_ext"],
  // verifyCert-caller-skip @ file 0x23b2: skip_rel=[]
  [@@CP2@@+0x542, "070c6f3f", "verifyCert-caller-skip"],
  // serverKeyExchange maxStack 7->8 @ file 0x245f: skip_rel=[]
  [@@CP2@@+0x5ef, "07", "serverKeyExchange maxStack 7->8"],
  // SKE tableswitch targets[1]->cave_ske @ file 0x2480: skip_rel=[]
  [@@CP2@@+0x610, "1600", "SKE tableswitch targets[1]->cave_ske"],
  // cave_ske @ file 0x3f70: skip_rel=[]
  [@@CP4@@+0x100, "41de885842de2c51225a3b2f120000000000550148002000bb001b01230192006a003a00120037013f01f200ca00fd00370117011f013f040250a9015a4402e657012b0002ee57012c002500049d0e41de54243c080a405471a1025b44a00b3f040250a9015aa1025b44c00338930f3f2404740402f5ab039304a2020141de54242e080a405471a2f5003f040250a9015a4402e657012b0002ee57012c002500049d0e41de54243c080a405471a1025b44a00b3f040250a9015aa1025b44c0031d9304a2b90041de54242e080a", "cave_ske"],
  // cave_ske @ file 0x403f: skip_rel=[]
  [@@CP4@@+0x1cf, "71a2ac00", "cave_ske"],
  // cave_ske @ file 0x4045: skip_rel=[]
  [@@CP4@@+0x1d5, "0b3f0402", "cave_ske"],
  // cave_ske @ file 0x404b: skip_rel=[]
  [@@CP4@@+0x1db, "015aa102", "cave_ske"],
  // cave_ske @ file 0x4051: skip_rel=[]
  [@@CP4@@+0x1e1, "c003179304a2960041", "cave_ske"],
  // cave_ske @ file 0x405c: skip_rel=[]
  [@@CP4@@+0x1ec, "242e080a4054", "cave_ske"],
  // generateEncryptor-body @ file 0x4064: skip_rel=[200, 201]
  [@@CP4@@+0x1f4, "89003f040250a9015a4402e657012b0002ee57012c0025a3009d0e41de54243c080a405471a1025b44a05f3f040250a9015aa1565ba15341de542428080a40547141de542428080a40547141de542428080a40547141de542428080a40547141de542428080a40547141de542428080a40547141de542428080a4054711f5841de542428080a4054711fa63fc93fcb3f0738cf3fd63fd83f0738fa3f1d401f40073823402a402c40073846404d404f400738664089408b4007388f409640984007386f3fe140e240ffffffff5f41ffff2726b84a064848005900010502020e3f080a405f6e9303231822573f02de57012d0057a1025840a75023513b3a9926403bac2f030000000000160004000a0041c0033893032c1841c0031d9303", "generateEncryptor-body"],
  // readTag-entry-tramp @ file 0x419a: skip_rel=[]
  [@@CP4@@+0x32a, "084e064828001900010502030e40a74f", "readTag-entry-tramp"],
  // write-handler-output-half @ file 0x41d0: skip_rel=[]
  [@@CP4@@+0x360, "664e064826005900000503020e41de2c503a2403940b3a240494063a240591032c183f02de", "write-handler-output-half"],
  // write-handler-output-half @ file 0x41f9: skip_rel=[]
  [@@CP4@@+0x389, "40070c224218592318", "write-handler-output-half"],
  // write-handler-output-half @ file 0x4206: skip_rel=[2, 3]
  [@@CP4@@+0x396, "ff41ffffffff8542934e8842", "write-handler-output-half"],
  // write-handler-output-half @ file 0x4216: skip_rel=[]
  [@@CP4@@+0x3a6, "294b064868005900020402020e3fc00317960323183f02e657013000", "write-handler-output-half"],
  // write-handler-output-half @ file 0x4234: skip_rel=[]
  [@@CP4@@+0x3c4, "125740c00317960323", "write-handler-output-half"],
  // connstate:read-cave @ file 0x423f: skip_rel=[23, 24, 25, 26, 42, 43, 44, 45, 61, 62, 63, 64, 81, 82, 89, 90, 97, 98, 105, 106, 113, 114, 121, 122]
  [@@CP4@@+0x3cf, "02e657013000c20312584104030d0f014204030d0f0108ffffffff932d410403fa0e01420403fa0e0108ffffffff931a410403e70e01420403e70e0108ffffffff93072c1857231857231822422a428442ffff2b423d428442ffff3e4283428442ffff22422a428742ffff2b423d428742ffff3e4283428742ffffff", "connstate:read-cave"],
  // write-handler-crypto-half @ file 0x42cf: skip_rel=[]
  [@@CP4@@+0x45f, "3fa74f23503a39990e3f3aaf3894032c18780301a1f023183243ffffa743b454312256485348d1005900020901070e08080f", "write-handler-crypto-half"],
  // write-handler-crypto-half @ file 0x4305: skip_rel=[]
  [@@CP4@@+0x495, "b90b06cf060b5a040102", "write-handler-crypto-half"],
  // write-handler-crypto-half @ file 0x4313: skip_rel=[9, 10]
  [@@CP4@@+0x4a3, "00cd23a903155723a9ffff5823514027bbd77a", "write-handler-crypto-half"],
  // write-handler-crypto-half @ file 0x432a: skip_rel=[]
  [@@CP4@@+0x4ba, "8b0276580332005a44027e58013300936f44028658013400c202275b45028e5801350093e44502ce580136005c46c0031793", "write-handler-crypto-half"],
  // write-handler-crypto-half @ file 0x4360: skip_rel=[13, 14, 15, 16, 22, 23, 24, 25]
  [@@CP4@@+0x4f0, "0c224293ce41a751413b2c7a08ffffffff423b2c7a08ffffffff413bb90315cf46c20317452202b658023700c203160603ff1703b6423b4502be58013800", "write-handler-crypto-half"],
  // write-handler-crypto-half @ file 0x43a2: skip_rel=[]
  [@@CP4@@+0x532, "08a18e4908a18a41a7", "write-handler-crypto-half"],
  // keyex-gcm-cave @ file 0x43af: skip_rel=[16, 17, 22, 23, 24, 25, 37, 38, 45, 46, 126, 127]
  [@@CP4@@+0x53f, "41a72c94054123b01b6d0c3b00240d01ffff02422c08ffffffff53413db01b65439f43a143ffff65439f43a543ffffffff0b44ffff2b27be4a054857001900010702030e3f23080a402c71234f40a72c9d0740a72c7ca1022c5023513b3a9927403bb002d6580139005a44a753393d24037a7a4f3f3d080a402c713f4401ffff02780401a1", "keyex-gcm-cave"],
  // read-trampoline->splice @ file 0x47ae: skip_rel=[]
  [@@CP4@@+0x93e, "453308", "read-trampoline->splice"],
  // write-header(maxLocals28,maxStack8) @ file 0x4b51: skip_rel=[]
  [@@CP4@@+0xce1, "0e0506", "write-header(maxLocals28,maxStack8)"],
  // write-trampoline->write1 @ file 0x4c38: skip_rel=[]
  [@@CP4@@+0xdc8, "413a33", "write-trampoline->write1"],
  // generateDecryptor-GCM-safe(MAClen==0->NullDecryptor) @ file 0x518f: skip_rel=[]
  [@@CP5@@+0x31f, "0ca0", "generateDecryptor-GCM-safe(MAClen==0->NullDecryptor)"],
  // generateEncryptor-entry-tramp @ file 0x51e7: skip_rel=[]
  [@@CP5@@+0x377, "671cde0ca00db90746cf671a0607de62021b671cde102402941c671cde7c57b9020fcfb90a28cf41060a235102671a06020915031b671cde381b", "generateEncryptor-entry-tramp"],
  // routing:cave2 @ file 0x5cd3: skip_rel=[]
  [@@CP5@@+0xe63, "fc004122de414123de654123de45412cde514123de494123de4da2ec004128702ade414123de65412cde45412cde51412405de49412410de4da2cd004128702ade414123de65412cde4541", "routing:cave2"],
  // switch-default:getConnectionState2 @ file 0x5e8e: skip_rel=[]
  [@@CP6@@+0x1e, "2600", "switch-default:getConnectionState2"],
  // getConnectionState MAC default->SHA256 (maclen32, de55 name) @ file 0x5eb4: skip_rel=[]
  [@@CP6@@+0x44, "6700de54242f080a405471", "getConnectionState MAC default->SHA256 (maclen32, de55 name)"],
  // getKeyEx TLS->keyex_tls cave @ file 0x5f13: skip_rel=[]
  [@@CP6@@+0xa3, "16dd6d155e", "getKeyEx TLS->keyex_tls cave"],
  // CTR-body @ file 0x60f7: skip_rel=[68, 69, 70, 71, 103, 104]
  [@@CP6@@+0x287, "094805484b001100020501040e08023cc692564004025d92015723503a41a7992f413aaf3794243a2c7a513b41a7990f413a413bafb5780401780301a1ee4141a72c7c08ffffffffa106780301a1ce404104026892021f064809480d11bb2616dd6d155f003701ffff0218054805481311010d12dd08023cc692553f", "CTR-body"],
  // getPriority stub->int[4]@.cod0x3268 + cc pad to 0x6294 @ file 0x625d: skip_rel=[7, 8, 9, 10, 32, 33, 34, 35, 50, 51, 52, 53]
  [@@CP6@@+0x3ed, "08023cc6925508ffffffff96042ca102234e38931107150d623f04025d920108ffffffff1b3f04028a92013f04027f920108ffffffff1b", "getPriority stub->int[4]@.cod0x3268 + cc pad to 0x6294"],
  // clientKeyExchange maxStack 2->9 @ file 0x6fa8: skip_rel=[]
  [@@CP7@@+0x138, "050102", "clientKeyExchange maxStack 2->9"],
  // CKE lookupswitch key1->EC arm 0x701c @ file 0x6fc8: skip_rel=[]
  [@@CP7@@+0x158, "18", "CKE lookupswitch key1->EC arm 0x701c"],
  // clientKeyExchange EC arm->cave_cke @ file 0x701c: skip_rel=[1, 2]
  [@@CP7@@+0x1ac, "b9ffff", "clientKeyExchange EC arm->cave_cke"],
  // getCipherSuites ishr @ file 0x764a: skip_rel=[]
  [@@CP7@@+0x7da, "8a", "getCipherSuites ishr"],
  // TLSP_hash.getBytes(byte[],off,len)@0x7870: ifle(9e)->iflt(9c) @ file 0x7870: skip_rel=[]
  [@@CP7@@+0xa00, "9e", "TLSP_hash.getBytes(byte[],off,len)@0x7870: ifle(9e)->iflt(9c)"],
  // TLSP_hash.xorBytes(byte[],off,len)@0x78d1: ifle(9e)->iflt(9c) @ file 0x78d1: skip_rel=[]
  [@@CP7@@+0xa61, "9e", "TLSP_hash.xorBytes(byte[],off,len)@0x78d1: ifle(9e)->iflt(9c)"],
  // cave_cke @ file 0xbe69: skip_rel=[]
  [@@CP11@@+0xff9, "0e", "cave_cke"],
  // cave_cke @ file 0xbe6c: skip_rel=[1, 2, 7, 8]
  [@@CP11@@+0xffc, "01ffff01", "cave_cke"],
  [@@CP12@@+0x0, "671401ffff0194", "cave_cke"],
  // cave_cke @ file 0xbe79: skip_rel=[]
  [@@CP12@@+0x9, "1b399306258813a1022302f659", "cave_cke"],
  // cave_cke @ file 0xbe88: skip_rel=[9, 10, 14, 15, 20, 21, 36, 37, 51, 52, 65, 66, 74, 75, 107, 108]
  [@@CP12@@+0x18, "00586714422342a701ffff044001ffff01671401ffff0125ff0084503a240f8451671401ffff015323543a2440849308671401ffff01543a25800084930a671401ffff0153a108671401ffff01533b24029404a2d4003a2440849604a2a4003e670524207c990c67143d01ffff02cda272ff67", "cave_cke"],
  // cave_cke @ file 0xbefd: skip_rel=[]
  [@@CP12@@+0x8d, "241f84af3e", "cave_cke"],
  // readTag-body @ file 0xbf04: skip_rel=[4, 5, 63, 64, 65, 66]
  [@@CP12@@+0x94, "67143d01ffff02cda25dff670d3e241f843eb5671a93376705671a80671a7e3e671a80671a7e94073e671a82962027984ce8ac3b4f72a0266b755257240508ffffffffcd3f", "readTag-body"],
  // readTag-body @ file 0xbf4d: skip_rel=[]
  [@@CP12@@+0xdd, "6715dea53f3e2c7a5f", "readTag-body"],
  // readTag-body @ file 0xbf5a: skip_rel=[23, 24, 25, 26, 32, 33, 64, 65, 66, 67, 73, 74]
  [@@CP12@@+0xea, "000001009d5127984ce8ac3b4f72a0266c747357240508ffffffffcd67143d01ffff02cd67062432080a405471a12827984ce8ac3b4f72a0266e736e57240508ffffffffcd67143d01ffff02cd67062432080a4054713a2420849604a2b3016715de2447086715dea0490922", "readTag-body"],
  // readTag-body @ file 0xbfca: skip_rel=[20, 21, 22, 23]
  [@@CP12@@+0x15a, "08992027984ce8ac3b4f72a02673746d57240508ffffffffcd67", "readTag-body"],
  // readOpen-body @ file 0xbfe8: skip_rel=[194, 195, 196, 197, 218, 219, 327, 328, 329, 330, 350, 351, 352, 353, 367, 368, 377, 378, 390, 391, 394, 395, 396, 397, 405, 406, 414, 415, 423, 424, 425, 426]
  [@@CP12@@+0x178, "0a4054716715de0c490b330ba004a29e002c470c6715de8c490d330da7a502490e23470f310f330ea79927330e310f330d310fac3e24088c8871b2330e310f2c7a330d310f2c7aac3e8871b2780f02a1d46715de74490f330fc402171100b90324cf330e0603cc3502de11a130330fc402001100b90324cf330e0603cc3502de11a11a330fc40c5b1100b90324cf330e0603cc3502de11a10423470c310c930eb90a29cf330f060a2a5202490a330aa02027984ce8ac3b4f72a026636e5257240508ffffffffcd6706242f080a4054713da502490c6714330c01ffff02330a330cde0d470d310d31087c470d3309020659019b006710233e24088c71b267102c3e71b2671024023a71b267102403310d24088c71b267102404310d71b233096710232405021659049c003309330c23310d021659049c00330c310d330902fe59019d0023310808ffffffff962027984ce8ac3b4f72a0266d625257240508ffffffffcd67062414080a405471670a01ffff0140330c23310d01ffff043f405f08a17e3d671401ffff0108ffffffffa5025a67144401ffff02cd3b2c941ab9ffffcf442344a72c06ffffff05490867", "readOpen-body"],
  // readOpen-body @ file 0xc19a: skip_rel=[]
  [@@CP12@@+0x32a, "0da2cefc3b2402943b", "readOpen-body"],
  // readOpen-body @ file 0xc1a7: skip_rel=[6, 7, 8, 9]
  [@@CP12@@+0x337, "442344a72c06ffffff05490867063308de0da2b0", "readOpen-body"],
  // readOpen-body @ file 0xc1bf: skip_rel=[2, 3, 11, 12]
  [@@CP12@@+0x34f, "0901ffff012c9414330901ffff01243994", "readOpen-body"],
  // read-splice-cave @ file 0xc1d4: skip_rel=[0, 1, 12, 13, 21, 22]
  [@@CP12@@+0x364, "ffff01a292fc3309bc404401ffff023f405f084001ffff013b18", "read-splice-cave"],
  // read-splice-cave @ file 0xc1f0: skip_rel=[16, 17, 18, 19]
  [@@CP12@@+0x380, "984ce8ac3b4f72a02665635257240508ffffffffcd67062433", "read-splice-cave"],
  // item4 SHA256 digest-name literal (ldc 0x322c) @ file 0x3228: skip_rel=[]
  [@@DP3@@+0x71c, "360024d86e65742e7269", "item4 SHA256 digest-name literal (ldc 0x322c)"],
  // item1 getPriority suite int[4] @.cod0x3268 @ file 0x3268: skip_rel=[]
  [@@DP3@@+0x75c, "6e65742e72696d2e6465766963652e61", "item1 getPriority suite int[4] @.cod0x3268"],
];
// donor holes: read all src candidates BEFORE writes, require equal bytes, write to dst after cascades
var DONORS1098 = [
  {dst:@@CP4@@+0x1cd, len:2, srcs:[@@CP2@@+0x27f,@@CP2@@+0x337,@@CP2@@+0x664,@@CP2@@+0x66a], role:"M1 virtual readUnsignedByte"},
  {dst:@@CP4@@+0x1d3, len:2, srcs:[@@CP2@@+0x27f,@@CP2@@+0x337,@@CP2@@+0x664,@@CP2@@+0x66a], role:"M1 virtual readUnsignedByte"},
  {dst:@@CP4@@+0x1d9, len:2, srcs:[@@CP2@@+0x27f,@@CP2@@+0x337,@@CP2@@+0x664,@@CP2@@+0x66a], role:"M1 virtual readUnsignedByte"},
  {dst:@@CP4@@+0x1df, len:2, srcs:[@@CP2@@+0x27f,@@CP2@@+0x337,@@CP2@@+0x664,@@CP2@@+0x66a], role:"M1 virtual readUnsignedByte"},
  {dst:@@CP4@@+0x1ea, len:2, srcs:[@@CP2@@+0x275,@@CP2@@+0x28a,@@CP2@@+0x405,@@CP2@@+0x52e], role:"M1 virtual readFully"},
  {dst:@@CP4@@+0x1f2, len:2, srcs:[@@CP2@@+0xc4d,@@CP4@@+0x1c,@@CP4@@+0x49,@@CP4@@+0x73], role:"M1 classref String(ske)"},
  {dst:@@CP4@@+0x385, len:4, srcs:[@@CP0@@+0x316,@@CP2@@+0x723,@@CP3@@+0x317,@@CP3@@+0x38a], role:"M2 static System.arraycopy"},
  {dst:@@CP4@@+0x392, len:4, srcs:[@@CP0@@+0x316,@@CP2@@+0x723,@@CP3@@+0x317,@@CP3@@+0x38a], role:"M2 static System.arraycopy"},
  {dst:@@CP4@@+0x3a2, len:4, srcs:[@@CP0@@+0x316,@@CP2@@+0x723,@@CP3@@+0x317,@@CP3@@+0x38a], role:"M2 static System.arraycopy"},
  {dst:@@CP4@@+0x3c2, len:2, srcs:[@@CP4@@+0xe71,@@CP4@@+0xe7c], role:"M2 virtual write"},
  {dst:@@CP4@@+0x3cd, len:2, srcs:[@@CP4@@+0xe71,@@CP4@@+0xe7c], role:"M2 virtual write"},
  {dst:@@CP4@@+0x491, len:4, srcs:[@@CP0@@+0x316,@@CP2@@+0x723,@@CP3@@+0x317,@@CP3@@+0x38a], role:"M2 static System.arraycopy"},
  {dst:@@CP4@@+0x49f, len:4, srcs:[@@CP0@@+0x316,@@CP2@@+0x723,@@CP3@@+0x317,@@CP3@@+0x38a], role:"M2 static System.arraycopy"},
  {dst:@@CP4@@+0x4b6, len:4, srcs:[@@CP0@@+0x316,@@CP2@@+0x723,@@CP3@@+0x317,@@CP3@@+0x38a], role:"M2 static System.arraycopy"},
  {dst:@@CP4@@+0x4ec, len:4, srcs:[@@CP0@@+0x316,@@CP2@@+0x723,@@CP3@@+0x317,@@CP3@@+0x38a], role:"M2 static System.arraycopy"},
  {dst:@@CP4@@+0x52e, len:4, srcs:[@@CP0@@+0x316,@@CP2@@+0x723,@@CP3@@+0x317,@@CP3@@+0x38a], role:"M2 static System.arraycopy"},
  {dst:@@CP4@@+0x53b, len:4, srcs:[@@CP0@@+0x316,@@CP2@@+0x723,@@CP3@@+0x317,@@CP3@@+0x38a], role:"M2 static System.arraycopy"},
  {dst:@@CP11@@+0xffa, len:2, srcs:[@@CP1@@+0xf2f,@@CP2@@+0xb54,@@CP2@@+0xe61,@@CP2@@+0xff0], role:"M1 classref DataBuffer"},
  {dst:@@CP12@@+0x7, len:2, srcs:[@@CP1@@+0xf3b,@@CP2@@+0xb61,@@CP2@@+0xe6e,@@CP2@@+0xffd], role:"M1 virtual write(int)"},
  {dst:@@CP12@@+0x16, len:2, srcs:[@@CP2@@+0xc4d,@@CP4@@+0x1c,@@CP4@@+0x49,@@CP4@@+0x73], role:"M1 classref String(cke)"},
  {dst:@@CP12@@+0x8b, len:2, srcs:[@@CP1@@+0xf3b,@@CP2@@+0xb61,@@CP2@@+0xe6e,@@CP2@@+0xffd], role:"M1 virtual write(int)"},
  {dst:@@CP12@@+0x92, len:2, srcs:[@@CP1@@+0xf59,@@CP2@@+0xfa,@@CP2@@+0x116,@@CP2@@+0x127], role:"M1 virtual write(byte[])"},
  {dst:@@CP12@@+0xd9, len:4, srcs:[@@CP0@@+0x316,@@CP2@@+0x723,@@CP3@@+0x317,@@CP3@@+0x38a], role:"M2 static System.arraycopy"},
  {dst:@@CP12@@+0xe6, len:4, srcs:[@@CP0@@+0x316,@@CP2@@+0x723,@@CP3@@+0x317,@@CP3@@+0x38a], role:"M2 static System.arraycopy"},
  {dst:@@CP12@@+0x156, len:4, srcs:[@@CP0@@+0x316,@@CP2@@+0x723,@@CP3@@+0x317,@@CP3@@+0x38a], role:"M2 static System.arraycopy"},
  {dst:@@CP12@@+0x174, len:4, srcs:[@@CP0@@+0x316,@@CP2@@+0x723,@@CP3@@+0x317,@@CP3@@+0x38a], role:"M2 static System.arraycopy"},
  {dst:@@CP12@@+0x326, len:4, srcs:[@@CP0@@+0x316,@@CP2@@+0x723,@@CP3@@+0x317,@@CP3@@+0x38a], role:"M2 static System.arraycopy"},
  {dst:@@CP12@@+0x333, len:4, srcs:[@@CP0@@+0x316,@@CP2@@+0x723,@@CP3@@+0x317,@@CP3@@+0x38a], role:"M2 static System.arraycopy"},
  {dst:@@CP12@@+0x34b, len:4, srcs:[@@CP0@@+0x316,@@CP2@@+0x723,@@CP3@@+0x317,@@CP3@@+0x38a], role:"M2 static System.arraycopy"},
  {dst:@@CP12@@+0x360, len:4, srcs:[@@CP0@@+0x316,@@CP2@@+0x723,@@CP3@@+0x317,@@CP3@@+0x38a], role:"M2 static System.arraycopy"},
  {dst:@@CP12@@+0x37e, len:2, srcs:[@@CP4@@+0x942], role:"M2 virtual read"},
];
