# Daftar hash SHA-256 sampel malware kampanye ZIP/VHD/VBS WhatsApp (ValleyRAT, Winos 4.0, Silver Fox, TankRAT, Overlord, SORVEPOTEL).
# Ukuran file disimpan agar pemindai tidak perlu menghitung hash untuk file yang ukurannya tidak cocok.
$script:KnownBad = @(
  @{ Sha = '550d08c8459ef11e6177309526c0738848d064f7de5c91e0760255fc93159f99'; Size = 3141543;  Name = 'ZIP umpan (Click here to view*.zip)' }
  @{ Sha = '053432539a408652f1104aad3c9c4d72d9e68f530f509aa5c982c75451f71958'; Size = 18919424; Name = 'VHD umpan (Click here to view*.vhd)' }
  @{ Sha = '539b49f6ddfa070d25adbd8cd47c10bbba5cacf5bf27fddfe89d96f0c729b2fb'; Size = 3361792;  Name = 'Stager Winos 4.0 (rime.dll palsu)' }
  @{ Sha = '12b9470634bb7f76419c70ee9a510147cd6bcfce920f2abee5afdd13901b383d'; Size = 6076;     Name = 'Payload terenkripsi (.dat)' }
  @{ Sha = '46883bc25c77678f60c1b836f4c438d87158c9af6b229f533522f635a0d5276e'; Size = 93664;    Name = 'Driver mematikan antivirus ZyArk.sys (Baidu BdArKit disalahgunakan)' }
  @{ Sha = 'c1e184615241fe69db3bf4093a22c7c0bf5d6072d2f51e558142b844e871084f'; Size = 5242880;  Name = 'Loader Silver Fox active_desktop_render_x64.dll (varian KuGou)' }
  @{ Sha = '38e37bdef23d31ca49c2b72effd4d46ab617b86a5227343a3e407cfb7af92971'; Size = 6787333;  Name = 'ZIP umpan 20260921125639-A901C2F58FFEBD.zip' }
  @{ Sha = '9524d7051fde6bfcfb8a90c305994e66df20686bd06cdfa9173149db9eb05467'; Size = 6966908;  Name = 'ZIP umpan 20260928011445-82407B6DADBFA0.zip' }
  @{ Sha = '88e32dfea6c94b16a89e9c3b66a01f5bc1c99b4abddb48060cbe5c06b77907d3'; Size = 2619192;  Name = 'Dropper ValleyRAT L3914012809.exe' }
  @{ Sha = 'ff5c63c88e165d842ca962c442dc6199e56f544b00d24c0580783771814f456e'; Size = 8263680;  Name = 'Loader ValleyRAT pdfcorE8.dll' }
  @{ Sha = '4dfce433a8cea1829fc8fc9d7284cb5fdb332695413923a7fa1b702fd637bcb3'; Size = 12928233; Name = 'ZIP umpan PDF_<nama Jepang>.ZIP' }
  @{ Sha = '7aad062881f577d7bb560bb7288800a29e041b11b3aef3c0103d08659e894c5e'; Size = 3950592;  Name = 'Image disk umpan DX03_702A.img' }
  @{ Sha = '743cc997baf10e3a072cd5dc6d724b1127b59c4d201524eaab3df0ccde6cbd35'; Size = 1610752;  Name = 'Loader ValleyRAT desk_compositor_x64.dll' }
  @{ Sha = '7eca6ff78c9a067293de9ac651b8f1292acc5f098e8e97dcafa1bdef9b8a61c2'; Size = 108928;   Name = 'Peluncur ValleyRAT berkedok pengumuman HR' }
  @{ Sha = '633700324ad7abdf0fcaee0498e4d3bef9093c51ee4d611e02303e0f8f1a58e2'; Size = 1559216;  Name = 'Program tahap 2 ValleyRAT' }
  @{ Sha = '25a87693ff2e67858bb5379f7f30092b1eba127307b0bcf24029d04911b6ebbe'; Size = 4444160;  Name = 'Image disk umpan berkedok laporan pajak' }
  @{ Sha = 'c09d9caef509f0f6001f1d3e3bb7f71d57aa77b7bfa751e198fe12c317cb77f2'; Size = 450192;   Name = 'Peluncur ValleyRAT berkedok laporan pajak' }
  @{ Sha = '42f21f4389db441c9b57b765320ba628673bd9856002bb20f0359bfd783d48a9'; Size = 463904;   Name = 'Payload terenkripsi _Top.dat' }
  @{ Sha = 'c5d9b6e889ac776410b9e70930bc12afa202843d8ec2aa971204c416a3251c76'; Size = 35896;    Name = 'Payload terenkripsi _Bottom.dat' }
  @{ Sha = '29f67c17b528a877949878a3d0453a34c6f5eee7d872edd33c0996b057b56258'; Size = 726016;   Name = 'Payload terenkripsi _Driver.cnf' }
  @{ Sha = '65662fbfee31784502f46a4ea3cf58a5146d6f6299b40391cd71c9fc67e3e621'; Size = 7107;     Name = 'Umpan VBS WhatsApp Statement of Debt(30K).vbs (MyCERT MA-1464)' }
  @{ Sha = '09cfe9dbd75095b17ccea62466ff128279e54a0d501587ec9c5b992b987b5784'; Size = 10145;    Name = 'Umpan VBS WhatsApp Debt Note (2).vbs' }
  @{ Sha = '03402dbfc9ccfe612c37405bbcf072c9c07273fe4f77e82f8238a31d0040094d'; Size = 5067;     Name = 'Umpan VBS WhatsApp Applicationform1.vbs' }
  @{ Sha = 'b798fcbc54e84c03ac2b7be97d016d05f04cd754db36dd5c6cfbf3aedd0b7dff'; Size = 6714;     Name = 'Umpan VBS WhatsApp Extrato de Conciliacao.vbs' }
  @{ Sha = 'f10dae1863e89f72adf8ba913b8a9fa898e6a430430098722e62600a2d4e94a4'; Size = 7107;     Name = 'Umpan VBS WhatsApp Statement of Debt(29K).vbs' }
  @{ Sha = '1f92da4c68b8c88edf6e055ef75efd1dcf55296e252545f5782880f6556564d4'; Size = 7094;     Name = 'Umpan VBS WhatsApp Outstanding Payment List.vbs' }
  @{ Sha = '6169aee26b75b486018e4fd10a2ec8d67de7d382c9f2900f2b8d78ea0c1cda33'; Size = 10144;    Name = 'Umpan VBS WhatsApp billing statement (2).vbs' }
  @{ Sha = 'cca9c3f98c6552a7b52132b4fb3d969db5c743b7e663e630d37ce8b2f619c30a'; Size = 10142;    Name = 'Umpan VBS WhatsApp Statement of Debt(A).vbs' }
  @{ Sha = '0d3d531a8fae455a0676ef4408a683c8af0671fd589bb6106aff4637439d73a7'; Size = 7146;     Name = 'Umpan VBS WhatsApp Financial Reports(C1).vbs' }
  @{ Sha = '452259dc297f56cf22c7932e8fbcefe821ef9c3127134074fae585f89355d397'; Size = 6971;     Name = 'Umpan VBS WhatsApp (kampanye Juni 2026)' }
  @{ Sha = 'a95ee5a8c40c7705f1612335f3e4f4fcd8a28692095c04e0d48f7a6e77caa42b'; Size = 27253;    Name = 'Umpan VBS WhatsApp Outstanding Balance Sheet(A).vbs' }
  @{ Sha = '3140c5bee192b0f125e188451a68b82199ee551dbab78c92d04711588c400669'; Size = 20694;    Name = 'Umpan VBS WhatsApp (kampanye Juni 2026)' }
  @{ Sha = '2223cc6687d89a5273041e5410948a852536ed8b63d67a8cec9e0fdae884cb64'; Size = 72856;    Name = 'Umpan VBS WhatsApp Penyata bank.vbs' }
  @{ Sha = 'f37d677ad936d6409e64a3ecc9f3685c455826db3dabbf21e8c54eb01ebd9128'; Size = 41784;    Name = 'Umpan VBS WhatsApp Account Statement(13K) (2).vbs' }
  @{ Sha = '01f1eb07125db5de0c2362afc777aa015f136feabd769628f01d01ac6472646c'; Size = 12538;    Name = 'Umpan VBS WhatsApp (kampanye Juni 2026)' }
  @{ Sha = '02a7db29d35cf01ed94b6dfb14a7026bb2906d8fa9a99ef801040c52284cceb1'; Size = 6494;     Name = 'Umpan VBS WhatsApp berkedok formulir pajak' }
  @{ Sha = 'd36f50ecfb6a9104f235df7aefdbddab699495532ede9c79ef1a577dce359a90'; Size = 61809;    Name = 'Umpan VBS WhatsApp Account Statement.vbs' }
  @{ Sha = 'cff48752738313b9cb36bb381bbd415ac7d2e8395387b972460b58983af68fb7'; Size = 7050;     Name = 'Umpan VBS WhatsApp Statement of Account(O).vbs' }
  @{ Sha = 'ae44ee4b40c478c109e795c328812d9ebb82750233cf18d0dd3ac1d4518a08c6'; Size = 7062;     Name = 'Umpan VBS WhatsApp Sila semak bil anda..vbs' }
  @{ Sha = '99681a15717aedb8f3d2df119d313334442f8505869866f8bfdabd54dd7c8ac3'; Size = 7078;     Name = 'Umpan VBS WhatsApp Sila semak bil anda..vbs' }
  @{ Sha = '69efbea795491bdac117a299f18977f1e2968a06e7cd3a11f6366169d7214b04'; Size = 7149;     Name = 'Umpan VBS WhatsApp (kampanye Juni 2026)' }
  @{ Sha = '4195efdeb8833f17e545d1e46bfcbfa634382a5efe5696cedc24043c9e116372'; Size = 4522;     Name = 'Umpan VBS WhatsApp (kampanye Juni 2026)' }
  @{ Sha = '3a18072502c440c51cf8bf42f21fa6fa3216788982892868380c04818fb61291'; Size = 7042;     Name = 'Umpan VBS WhatsApp (kampanye Juni 2026)' }
  @{ Sha = '1c5e88505728e1b11507fe7d6672eb89de200bd45c79030fe60edae2a17b69cf'; Size = 5337;     Name = 'Umpan VBS WhatsApp dfjieya.vbs' }
  @{ Sha = '3c9cc5b72fdd0a52fcecae8c5b952933163527599a15189a01ded39a1a8609e4'; Size = 5332;     Name = 'Umpan VBS WhatsApp 0lf.vbs' }
  @{ Sha = '5adf130842c88d6b732def0f5fd1be2a889a3f7dfbc5af5ff7438374f3ded233'; Size = 10396;    Name = 'Umpan VBS WhatsApp iowepv.vbs' }
  @{ Sha = '27b5cea842c0add3cb0d7a106ee190eda65201e45cfcfd20f340fd26d1290118'; Size = 9450;     Name = 'Umpan VBS WhatsApp btksfmsi.vbs' }
  @{ Sha = '07f4130e0a52e8c63d8c3dcc989eb185161ea917a9c45900692fdf031af13ab1'; Size = 8990;     Name = 'Umpan VBS WhatsApp home3.vbs' }
  @{ Sha = '845d8887ec023255c9896d1644c821168c33b5e8426519228ab3003715fe19dc'; Size = 5510;     Name = 'Umpan VBS WhatsApp zipats.vbs' }
  @{ Sha = '50c74b468c217776b8890b841baefec8b196b14083a7873a9201c838a8e4c90a'; Size = 6400;     Name = 'Umpan VBS WhatsApp 1122.vbs' }
  @{ Sha = '76d351946565aed51b1cb8361097ca5e7d9a6d281300a188cfa8aff9b6845234'; Size = 2863;     Name = 'Umpan VBS WhatsApp payload_1.vbs' }
  @{ Sha = 'be532be5beac3c7656654628cc557e546aea3ee47c0046428a53d23ac58875d1'; Size = 2883;     Name = 'Umpan VBS WhatsApp sac8.vbs' }
  @{ Sha = 'c30408b75ebc58d15f2766db15e3789dbf2909b0d71c99a13499e25270c275ee'; Size = 38365;    Name = 'Umpan VBS WhatsApp 6oy.vbs' }
  @{ Sha = '28292b9822d83e28c0a5bb3befdd5b188be351314e9b3a1c2740702722999cfa'; Size = 6403;     Name = 'Umpan VBS WhatsApp kof.vbs' }
  @{ Sha = '4a1b69a8ab51378c1e36c5d9944c4a345e0502cb8cfe2ab7fd9a9496553b02c6'; Size = 31554;    Name = 'Umpan VBS WhatsApp zip_bloy.vbs' }
  @{ Sha = '3fb74a2ca0526e34eafa9060f4a548d6c60b79966f4ff9facf47098a3a0391e3'; Size = 6899;     Name = 'VBS WhatsApp tahap 2 spsx.vbs' }
  @{ Sha = 'c26a0e6c06cfaff5680d6ce03a1028dfe04259f0c568904dc6e3d6764a9951b1'; Size = 1193;     Name = 'VBS WhatsApp tahap 2 run.vbs' }
  @{ Sha = '3d1a86ad729817d85377f59c3d5dcc67ba59af9824ae64aea8e626f6a4956d52'; Size = 1592;     Name = 'Pemasang senyap ManageEngine setup1.vbs' }
  @{ Sha = '7d266ee06799032bbd627e19d5dedeeb099deb9666d2557e487599dcd146e8bd'; Size = 32869697; Name = 'Paket pemasang ManageEngine alOffic.zip / temp.zip' }
  @{ Sha = 'a8000f6bcf5b22fa1b27ca1901f743fe252cfae95b33aab58ac8f70e6755abb4'; Size = 32869803; Name = 'Paket pemasang ManageEngine lose.zip' }
  @{ Sha = '74e58a7dc7b4d2395175bc4c46dd806ab5b7d0e8131944e953e2f73a2ab925dd'; Size = 900;      Name = 'Umpan SORVEPOTEL COMPROVANTE_*.zip' }
  @{ Sha = '177bf59f3566ba84a15dfb29a944d256fd65f490f6e5b45b6c313eab60f31d8d'; Size = 1041;     Name = 'Shortcut SORVEPOTEL COMPROVANTE_*.lnk' }
  @{ Sha = '03f24d66323fd63b5f675dc48bb413ac688f93f55cd6ea1f72342cec7b795961'; Size = 32869803; Name = 'Paket pemasang ManageEngine ffice.zip' }
  @{ Sha = '595d90dde0e74566397cffb01d51035336cca27124bea81f3c07179ed221a771'; Size = 32869805; Name = 'Paket pemasang ManageEngine ficeo.zip' }
  @{ Sha = '6065297689a5072e649970a7b59cadb2201a257cd11261d361e884cda63d74d5'; Size = 32869794; Name = 'Paket pemasang ManageEngine baollaaa.zip' }
  @{ Sha = 'd73ae223669bea2ffbb614fa947bc076a4d26894a0de87b1f0a9b64deddf678f'; Size = 32869800; Name = 'Paket pemasang ManageEngine sunlloo.zip' }
  @{ Sha = 'e8e133c761d5aac5af8525286185dae8efe5963ebcd1eed8521682dce4713a8e'; Size = 32869690; Name = 'Paket pemasang ManageEngine chrmgolm.zip' }
  @{ Sha = 'e7d45a098c6f6cc6f3732342a04a1623fd1600cbf89ed8b40ecff60a9550299e'; Size = 32869689; Name = 'Paket pemasang ManageEngine LocOffice.zip' }
  @{ Sha = '3cd7b59ce013f160b2184c1c01c043a1e3be6b45e1f68fa87ced7d8782ab7517'; Size = 32869797; Name = 'Paket pemasang ManageEngine 8aa.zip' }
  @{ Sha = '03643c2de44d47baf485ac13ef19ccd5fa57872b0b54fcc51e92bb1da102dd83'; Size = 32869812; Name = 'Paket pemasang ManageEngine Lfic11e.zip' }
  @{ Sha = 'ef29a493709ee78d1e27d8146b7315b3a6f673e6f770696993b7712dab2b78e0'; Size = 32869796; Name = 'Paket pemasang ManageEngine azhu.zip' }
  @{ Sha = '548736f279070da7d9c4681768e915dc5e8771980c90dd523389acd13871cc64'; Size = 32869799; Name = 'Paket pemasang ManageEngine kioop.zip' }
  @{ Sha = 'fddab5f43dbec60c3a1820567319718a3054fa9a4417b589c4ffbfaa2b4a5691'; Size = 32869795; Name = 'Paket pemasang ManageEngine xiaox.zip' }
  @{ Sha = 'c232666d44d6b4b22ec8f0b84fd9f3bf7d3a06fec40247c88e1f2b0784b75854'; Size = 32869799; Name = 'Paket pemasang ManageEngine .bin' }
  @{ Sha = 'd32c6269361615085cf996dd14e0b2c0a07bd5c20dd6e384da55d79bb7a064b9'; Size = 32869805; Name = 'Paket pemasang ManageEngine .bin' }
  @{ Sha = 'b988bc34d240204a586504d73a04b82e70fa71fab93e26ee85ca89cc1d26ffb8'; Size = 32870031; Name = 'Paket pemasang ManageEngine .bin' }
  @{ Sha = 'f0ca28df5607f66448229439e0bd2adb0a3a134952ad83bb41aa5e45cdf9eed2'; Size = 32869811; Name = 'Paket pemasang ManageEngine tanpa nama' }
  @{ Sha = '6d68cac0477bedd3fdac978e9553dcbac1719ddb1a2e5c5deeb8179f53dc2c80'; Size = 32799144; Name = 'Paket pemasang ManageEngine 25405092496.zip' }
  @{ Sha = 'b57b23342e6d7dbaf4cebd3e3664bb2697eca3e8593aee6a81757cd30dbf6e92'; Size = 1670;     Name = 'Konfigurasi server peretas DCAgentServerInfo.json' }
  @{ Sha = '68eaeb29ad982b515ef13fcf731a60ec2b3c02e5be250a0099c7cff5fdc90048'; Size = 3950313;  Name = 'ZIP umpan SENARAIDOKUMEN.zip' }
  @{ Sha = '5f7446871ba78c9c19eac3b5bbb1db62a983b754100e6d5b0b502966fdfa2e74'; Size = 3972897;  Name = 'ZIP umpan SENARAIDOKUMEN.zip' }
  @{ Sha = 'a692da9f60b4eb890c8636bb57e380af7d6517835b863e66c81c3f8b00658cf1'; Size = 3868051;  Name = 'ZIP umpan SENARAIDOKUMEN.zip' }
  @{ Sha = '355ee70e091b82b987d09db3cf8ba4176da316c220a72742f74a9e604199c79b'; Size = 411648;   Name = 'ISO umpan LHDNCUKAI*.iso' }
  @{ Sha = '1b89fbcd8fdf994ca32c48889ba617919ee16443692b1cfc7a2b8f3f5518a2c9'; Size = 448512;   Name = 'ISO umpan Open_to_view*.iso' }
  @{ Sha = 'de0b9b6656c9e9fc9db4271610a09c2ae27d07c5a4757e94b2e0314a9dda6ee4'; Size = 25672;    Name = 'Peluncur ValleyRAT Open_to_view.exe' }
  @{ Sha = '5634caef6a5988f33d5116c74403892ddb648929983c52a6b9d7893ac5549401'; Size = 3041300;  Name = 'ZIP umpan <tanggal>-INVOIS_<n>.zip' }
  @{ Sha = '2db09f27b7f8b17dee095f71e65910864345659a7c4fe00d0fff30f95d0a8c57'; Size = 3347821;  Name = 'ZIP umpan INVOIS.vhd.zip' }
  @{ Sha = '0569371406eeca4d84078be94c2be98916294b89a7121c1e757b687a5ccdfe30'; Size = 3170806;  Name = 'ZIP umpan Memeriksa.vhd.zip' }
  @{ Sha = 'b46788cb5d9def3e1c7136de29eb8904ac9543b5c28035fb1fa0e9006c3aeb29'; Size = 13063;    Name = 'Email umpan NOTIS TUNTUTAN CUKAI DAN PENALTI.eml' }
  @{ Sha = '9eaa140159f6e91af428a5f3ae608a170346238eb4ebca27ed36cb791af8bfc4'; Size = 1766235;  Name = 'ZIP umpan SSM-1.IMG.zip' }
  @{ Sha = '3a89fee824764cd99e6e0c7c7f1655bc2fe1bd41b79ab4f2eb0074e0e866fd9b'; Size = 4525653;  Name = 'ZIP umpan PDF_32JG2C_*.ZIP' }
  @{ Sha = '23b927dd668e5707d1de867e9e3f6217ef8cfc6803d18ac9a168dcfc9416070b'; Size = 3140084;  Name = 'ZIP umpan SOA.vhd.zip' }
  @{ Sha = '971eecc4288a550ff9606dd8af9601c10714f9e41a2d5fcac325647a0cdf0cd0'; Size = 18919424; Name = 'VHD umpan 10200944247016.*.vhd' }
  @{ Sha = '07806661d056305e832b509a1b517241420d8aa6bccadaff5e0768d5131406fd'; Size = 2009626;  Name = 'ZIP umpan JK-18005144.zip' }
  @{ Sha = '426bfd72b3143c76c83bfb3246f820e3cc17902ea04293a35764b67fc635ec3d'; Size = 655359;   Name = 'Sampel ZIP ValleyRAT berkedok pajak' }
  @{ Sha = 'e43c872558aeac504df57d7f292518086f61c8b5c4abf282576bcf6bd1cecbed'; Size = 1564951;  Name = 'ZIP umpan TAX_*.img.zip' }
  @{ Sha = '97ca10750526e7026bc65cb77d71afd47312834080ad991f385e883506198cc3'; Size = 3913007;  Name = 'ZIP umpan Rekonsiliasi Akun.zip' }
  @{ Sha = 'cf8ee9652aa18d5f2326669c7e392a137966ef3200e11847b4752900c241148b'; Size = 32506368; Name = 'VHD umpan dari Rekonsiliasi Akun.zip' }
  @{ Sha = '7173bd2d0f2f17b2fd1e71ba09a9bd03807b3af188dae725bb5c2606781bf620'; Size = 12583424; Name = 'VHD umpan Notis Denda.vhd' }
  @{ Sha = '5a08a4196574ef2ff72c103104a23a0f5c27475d678fc847d80f0e2ebae5ae93'; Size = 14716928; Name = 'VHD umpan MYS2026C*.vhd' }
  @{ Sha = 'c163f979d5dec3a40b7f14ef03b4ca9af62d785c615568f1e08de5af321f4386'; Size = 638313;   Name = 'DLL Hidden+System hs_rt32_*.dll di Temp' }
  @{ Sha = '18db96354a00c1be908e4f3faebe7ab51e83d7e3342124bb7cacc5dbf7856d1a'; Size = 18713;    Name = 'Payload terenkripsi eneio64.dat' }
  @{ Sha = '2c77d954eb79cc5b038b024d84848360d496b51c85ac8e97399d70d1bc3d0413'; Size = 1288192;  Name = 'Dropper ValleyRAT WinCombo.exe' }
  @{ Sha = '701d51b7be8b034c860bf97847bd59a87dca8481c4625328813746964995b626'; Size = 16603648; Name = 'Loader TCLBANKER' }
  @{ Sha = '8a174aa70a4396547045aef6c69eb0259bae1706880f4375af71085eeb537059'; Size = 3844096;  Name = 'Payload TCLBANKER' }
  @{ Sha = '668f932433a24bbae89d60b24eee4a24808fc741f62c5a3043bb7c9152342f40'; Size = 3845120;  Name = 'Payload TCLBANKER' }
  @{ Sha = '3ba89047b9fb9ae2281e06a7f10a407698174b201f28fc1cadb930207254e485'; Size = 109848541; Name = 'Pemasang Silver Fox' }
  @{ Sha = '9ace6a1e4bee5834be38b4c2fd26780d1fcc18ea9d58224e31d6382c19e53296'; Size = 291328;   Name = 'Komponen Silver Fox' }
  @{ Sha = 'a14b681ec50328d3ac04f76ac18ef96fb7176425ff96325e2099ea57df3a1998'; Size = 149504;   Name = 'Komponen Silver Fox' }
  @{ Sha = 'ad91e674edb5f376d27a3c56df45ebb967229ee9ba623ec158f8c4835d577def'; Size = 1724051;  Name = 'ZIP umpan .img.zip laporan pajak' }
  @{ Sha = '5f8e2cbb69fc774b1e770636729ea8ae2242b91f25a5b4818ff08965a49f0558'; Size = 22776198; Name = 'ZIP umpan 20261030C754FC89.zip (sideload libcef.dll OBS)' }
  @{ Sha = '13018ec3150e92eccb0ebfe8c1e2a47152d84bf50919987c753939c9b5e0f365'; Size = 104857600; Name = 'VHDX umpan 20261030C754FC89.vhdx (sideload libcef.dll OBS)' }
  @{ Sha = '64002d80150dd9c6dc27cee586d12bc8144ba2ab11066eb67877cc10c1dddefc'; Size = 47764992; Name = 'libcef.dll palsu untuk sideload OBS' }
  @{ Sha = '9a6b0c60745faa0944c8f47d365f17f8ae19ae044be87251e17c49efb5a57f59'; Size = 2077267;  Name = 'ZIP umpan PDF_R6LWXF_20261009152217.zip (sideload libvlc.dll)' }
  @{ Sha = '67b6f787371c1ff435cab4370ef4c158b90b10bd6226821380dbfa8cb310154b'; Size = 125952;   Name = 'libvlc.dll palsu pemasang ManageEngine peretas' }
  @{ Sha = '398e35fefb034bc4b4b25b4ba1ec4a7ff9fde5ad557ca141cb43e7536bae0f53'; Size = 4344811;  Name = 'ZIP umpan 2026.10.14.zip (sideload CRcliENT.dll)' }
  @{ Sha = '9c8a508b2063719d7bc50a248c91197349cf756c9f755c6164ee73b33505dc09'; Size = 6060032;  Name = 'CRcliENT.dll palsu' }
  @{ Sha = 'f8a5e09c793aa7b56819c42ae4a45c28306c684c4e9052f49e861ce2041debe6'; Size = 15640;    Name = 'ARPHADUMP.DLL palsu pemasang ManageEngine peretas' }
  @{ Sha = 'd315ec62c5207f2d5b40305cf63a8df5fed05a89d37e1de01195c8cb5bbfa44a'; Size = 1740961;  Name = 'ZIP umpan Financial_Report_*_PDF.*.zip (sideload UltraViewer)' }
  @{ Sha = '508a83c08e647d2ac339729510538d54a0d6782e1b31837fe7b460cc2af7f519'; Size = 2657760;  Name = 'Backdoor msvbvm60.dll palsu' }
  @{ Sha = 'e2bf8b7cd396ee950a5b6911ea098c2e49d4ed002a6c04d5d660ccd4f7d66baa'; Size = 5390336;  Name = 'Image disk di dalam PDF_C2841_20260911100446.zip' }
  @{ Sha = '9bb1fc7af052fa22759101ec10e01c2e35ae7a83e30c7836cb7aa041df6dcaf4'; Size = 402;      Name = 'install.vbs pemasang ManageEngine peretas' }
  @{ Sha = '180195558475b32abedb88b3103c06ee464148809986b78de32d8fdba897c516'; Size = 20480;    Name = 'UEMSAgent.mst pengarah ManageEngine ke server peretas' }
  @{ Sha = '50e2d8a24a26e22cc179767299fd65dde83bd166ab8ed9c3ae25278a1b953cfc'; Size = 2018504;  Name = 'ZIP umpan TankRAT CP14_Notice_*.zip' }
  @{ Sha = '37203ae9e53b8dea346882ca9fc782abcde8006764d8c70f23cdf2e26a1566ee'; Size = 2017936;  Name = 'ZIP umpan TankRAT Notis_CP14_*.zip' }
  @{ Sha = 'd10163e71436cf8a827af30737a5b0c96dddbcc0cfdf861142493a871cd1f0be'; Size = 122962;   Name = 'ZIP umpan TankRAT MyInvois_e-Invoice_*.zip' }
  @{ Sha = 'a07ef268104ccd8691a0f80ab698820f4c202a4955d0fd40564e7f48f84ed9d2'; Size = 123280;   Name = 'ZIP umpan TankRAT e-Invoice_INV*_Tenaga_*.zip' }
  @{ Sha = 'a594af1439096e08255b7fe89b736ad7bda8b194bd6674bf464d985b185c3778'; Size = 122309;   Name = 'ZIP umpan TankRAT Penyata Akaun_*.zip' }
  @{ Sha = 'ba0a76532db536e62034c212536f3e60594cd2248fdedc9ba73b8a2380367f99'; Size = 123510;   Name = 'ZIP umpan Overlord berkedok pajak' }
  @{ Sha = '78714f6f57c5177201837ce7a6185a2b2bb00a074883fc6cf03b8ade192a20ba'; Size = 135680;   Name = 'Loader TankRAT badata_x64.dll (build 1)' }
  @{ Sha = '79667b9fab75fb02b3a2ff59bb1fad5bc1b4feb3cd7942c143ce4a15d6d04856'; Size = 132096;   Name = 'Loader TankRAT badata_x64.dll (build 2)' }
  @{ Sha = '9500e41175cbe66a3e95bd863e0e855cf15f51ab9a44024fa082697ec992db0f'; Size = 109056;   Name = 'Loader TankRAT tedutil.dll (MyInvois)' }
  @{ Sha = '4841193715abddabd3b85e8d9bab651ffd7169286365f59b6dc0f1fde1be8d97'; Size = 109568;   Name = 'Loader TankRAT tedutil.dll (Tenaga)' }
  @{ Sha = 'e509be3c9befe158b710542bf3409ddff9866b0a74f3d321c39750f9017087a5'; Size = 105472;   Name = 'Loader TankRAT tedutil.dll (Penyata Akaun)' }
  @{ Sha = '4e79b2033fe0c38372face45443f38799aa22253b380d3d553261c991bdbdc56'; Size = 7513303;  Name = 'Payload Overlord terenkripsi devin-update.dat' }
  @{ Sha = '0eb261b68a7e9c671984a95fec2c50d2a213b4b8343ae5411044ef2291d01d16'; Size = 7513193;  Name = 'Payload Overlord terenkripsi settings.dat' }
  @{ Sha = '7a30d6bf458da8cd1261e2c04428711e5b6d22a559b494e158520d2b3118a7fa'; Size = 7513295;  Name = 'Payload Overlord terenkripsi' }
  @{ Sha = '493a99e679eb26d7be631fee3956b2cec4fe1e384f58ba8b65d80d0661ab1ee4'; Size = 7513302;  Name = 'Payload Overlord terenkripsi devin-us.dat' }
  @{ Sha = 'e2883329bbfc82612181b883f30298992cbfbe22cf17041940e51227a92f4a31'; Size = 19432960; Name = 'Agen Overlord RAT devin-update.exe' }
  @{ Sha = '8c4b1f299600584aecfec60750ac461e20d58a5dee207c40a8a9258b0e3a5595'; Size = 2175525;  Name = 'ZIP umpan WhatsApp TBK20261104_9635.zip' }
  @{ Sha = 'a490e729feafaee29873331fbaab9b653c7e1285a3e93b21653520559c210adc'; Size = 1869312;  Name = 'dbghelp.dll palsu untuk sideload notification_helper.exe' }
  @{ Sha = '67731346556f1e8921d0be0f346315298c5d683160a5d7cd906e02cc276e108e'; Size = 0; File = 'unityplayer.dll'; Name = 'unityplayer.dll palsu untuk sideload Toolkit.exe' }
  @{ Sha = '9af5d2aa96fae12f4e374523c02f0579002c63964b0114d2cc79782e9412b33f'; Size = 0; File = 'UX64';            Name = 'Payload UX64 pendamping unityplayer.dll palsu' }
)

# Daftar kontainer umpan (VHDX/IMG/ISO/ZIP) dari registri Kaspersky & MyCERT MA-1491.
foreach ($baris in @'
02a39ca8ca9c8afe3d6082901d4feeec3ccb98650c76fc010a77b149d092c76a 71303168
02fde26cb24984edb6a8d2369d54d90d586e87a7fc22b7345144832c61ac6c3a 7268417
06a4cc34893707ceef544a696056f93e4d09658758bc4a2e4c2a0a9ed2df6fb5 5959680
0e05af52444835f2546d955707a660747c0f9b6e242fde2eb08aab0276e7bda9 37748736
0e5eb33573ff83fe6dc3db12ee9a9b5e0f90ce251365ada01c9130790b7df40b 71303168
12c06241a24a03f21111a454e30240105ab1855d94959101d601a767aec77394 37748736
135d5b3e0f24f65af14a3ca372b9bab951913f531d13e9cd803985fad0ae80ef 37748736
13b56fa0e3c53397147f0ec25f79e28a751063758c857d3f3f51d675a4010d68 37748736
14eb3e240d4e5eee2e80688fb3b77a707259b80563aea944677d78b46aec69aa 8658622
1560bb88388c3914dbfbe9e9a2c43fd30d382bb414f794141b08127201e1d76f 71303168
1715fad2b3e8130e7c8d3ff1a4be1c85a4f141d47403bfbd126854b8128e2757 313344
18b220b6a4b2d33228910c42721283ecb270b0d53ab1f114c5ce89b95177ad41 2479821
1aedd1a668d74bd929a5d832f8f54e5a631eca92774fca5dde38203c3a574544 37748736
1b08d38f6588f896880c080973b7282131a8e2120363b2015cc2382e4f8f7ca8 63795027
1b2f337098a6570ef7341388077bc7799bcda9093f04bf1faba17393ee2287f7 37748736
1c9b60387662fb3ea736339bbb00244ee404f4c088df673fab46af9d1ce5fff1 8212480
1cd7d58df3390b3262c08f27ef90161d3bd217fa13d3e83890d563d4a6eb5819 71303168
1cdca91edeac04705334461e0a7758e339d23427bd721c18abbd1ab8dd4393f5 37748736
1fda6926c3bf7ba9163bb1434bb3f2ef66de2bb3f9558374a1a4b4c79cb14c3e 37748736
20aa371f734826cbdef4d48ff556e2bb8db8435302e6f7d82728b5b8391c4c97 37748736
2361d157cf9d4e54a8716223876e4099f3ff2a46be0bb62889ec58cc559a672a 37748736
23e2f43053a5eb0b4dc5e79b2dfd1961da468ba1b4e8d4460efbd768b49a5e45 299008
26d7ee66196c80df47f43b5723000466c13cd20e12959e9c0f47f8806d4c3fc1 37748736
27359af83c0c842678a01474469c352ce00dcaa39cd997c638326c82ac781e8a 37748736
27767b75ad1c5b7fc2844363bb28091b22b80016d47af6359831d080bc2eb7ed 5959680
2782ecd79d3c6e8ede02b4c141d4dfe7f9ab9e954c90c352aea21a3b9833101e 102755
2c6a7940c33e1254fc7fe8f79fcf7b09aae53b7d407ec0550507db38d638ac18 4800512
2e35ee3e15b2260246477186cf52258c426c97b4fc223b0f558e8c468363fdf1 10420224
31144ec715288c9098a4cb3a7ab1f20ac69edc18ab93ff59b25ec9b6047faae4 37748736
320763f4ac63a15f2a9b690c1d7adc753c3d8665b1371578f80a25417673ec95 2479801
36f47e5e635e523fc6fd3e74f4d830c682ec2ff0f5be99660d856660ba368f6b 37748736
37a5d83567805f56a2a4b7f400883bfc4c7de9e256cf0494cec4046772be04f0 313344
37f57867c9083267b9be8cadfbd93b6d14a317909b046a6e52b8fa0508030b99 37748736
3a0babacc548eb16f7f21188a00435d0ea88c6e94eb290e625bd5ff214bd108d 37748736
3cdc667b0979cf26989d99534d3681530fc973f6afe4f5dd15b40e5e6c0e6db7 4800512
3fd065d5455e576a818196dba012d1f739b8ebe73e1be4d176d8503a90e83485 37748736
43f6d3db90066d1c43b655fba3b509315c32ba6f4a2c0712c41bbb3bb2a963f6 37748736
44ad12116111f49351771c8425dde42031bbea769011492cc30a96dab54849ee 296960
49eac5cec473e9039f96ee57358bd07fc25b494e21b703ffc5d0740b85730a4d 37748736
4a762ec05efedb00fb2bfcffcc606bde3bcc30dccac194dc727cf763579080a6 37748736
4a8ffe26ea034dcc8233e91085e5938674d64df268cdd6a55e4bd87d22b2c48c 37748736
4a96974af2533cf6fd8da322362764c92a1cca360c8ceb81acdb460b39fc01f1 37748736
4ad3d6788079f54e92ba7f36e69524b85904ee21e42c89eed0b2bd4fb64f338f 11559318
4d02026c1a793edd68875b6f410ef43230d842c0d9466f5064d04d44efb36e37 109163
50a1c7c9eb5436e24298733d7f74949a9bc8aa9e45b79c5d46edf7bba0bbfb66 37748736
5235cfc82602ec70f414820fee175dd7a1448ca5ea9e3129fb62365e91689a46 4675103
536e05cbcc288f6d5044d3bc3a995e8062be87217337785127c5bf81013cd75d 4800512
53d4271b6f845afe81a722c85ac9c4e345372a3a0da7a9be50f4d372c83fd683 7532919
58b947ef929262267c82cbcbb841c59e18a656aeefdc856f024f47467b0453ac 291906
59ffb17e20314f45d47c486b921c1167967e8753ffc14619cdcc404c1165e872 7616512
5d194b9b0188b5846522fc3665b2dd49d9d27b044723b45a58af054293cde262 37748736
5d87af184942b81316dcd49f7bae9aa62f665765561ed9d1feec7676aa540988 10878976
68cf43b2f2da59ca38ec53d5c0b4eda0476c353fd46591c87609ce6dc8981eea 71303168
6b6e12c2c3680d52ddd728c837a7d75a4ab69f763cade512bc2b1e61e8c15d92 37748736
6cb4afc9a58dd688aa2009312acbafc29d9ca8e8447ca649de52e0c17a0edda1 9184256
6d89846f29dd17fef937971e561889daf384fdebc05ebe65be4ad7036f38fe99 37748736
719453d29091dcdb8723b1b9efff818b17a58a92faa234692efb5bf4f453de81 37748736
7248f4195cd6127e674888de5ffdabf377d5079db93e335224eb09438557296a 10485760
7cab7991e88f631f4fc51d18eb3507cd4aaa66659742c22e7f83fb5309b5cdf7 37748736
7cdf28a9abb4a29015cb1954a7d5f75b6ad6871f1124e031e43618e8bb07e5d8 37748736
7e3e3801f96886b8bee3740930babe22a0219270e8d68f1bc334bf6e8439aa48 10420224
8098395632678a72a5d5dc1840dacb0073c25a1292b39e6edd4af8d3ec0c2da2 10420224
80a81fe75a6ad918b7e352b792de52838080f8cd2d831fdb59495bdd16036c56 37748736
852aba95254e9af57284f5335831c37a00a755598c59804a071b426005eb28b0 7420287
85e67400001efc435c5648477847a1d12def7e3ed1863def369a04201636d1d3 4800512
87ccd6e4577f873bb66246c983225f8c336fa58c5283ac8bf39654da62a003c8 6922387
87fbbb20904003630db2f82a7053ca4bdc77a7bcd68dbd3def0677cbc4d15f1c 7616512
8ad984f47871496bfae879f9b6616f8cea7d5cf4f6a0f7e79a8a0f615a732dba 8212480
8c2582fd9af40db2bb0f7864b7d88bef87ee836ca1c2d6500b96138ba2442847 9022464
8ea86d6bc9f4051c2e73a67d549f810d46310cb7cb3145861a2ded556b4ca92c 37748736
9182db88c6018abca836bca6f7a2d7d3fe98d08dcc0c5e2fd5f91d9f9f53194f 37748736
92f3b7e85234ee4d13a0b8c98dd8d5b3b668d64c3f3a6a10cb14eed3912760ee 37748736
935394cf6573a00c5b817bbfa6e0c2cf2edfb2498ee247e99c41e998ae2c878b 37748736
94d7a12c2dd59f182c5b16191bfa23ef56ce8431baaa7c392d6307446580aebd 133061
970d3a4c3c6d7c8b6e5ca8127b5d558d2b43fe866fb1154cfac6ee2dd4d49e8e 37748736
9a26e98c4f1d2df4fbeab6a3f0557e27a3f66e45a23b260c618f22196c53a17a 6794097
9b1d9a26fbf0402eab9bc5f789e039979db86dfdab0d0cf59d70da9ca821a883 298853
9dd371e6337d3ff39b69ac45a7f7daec7a13a7c8f44e208a64783cefc96def76 37748736
9e4ae7eac8fe39999c40c853d3bcdb49a64d990a80fa215035b611f8fae1b43b 37748736
9ef3dd250200a8a74c59dc2a1f011ec053e6f9d5a9834f328b4c7de29e5a7e69 4800512
a18aa3ee1f2b97c5beb8d6ed5e021cc93e45e2c586e3639ff70db86e8fe5a03b 10354688
a35f03736a2df68228dcc7e8c9b72385cccd9ace5d2c9cfa307d81d153c15a03 37748736
a44e3d32b8a3cb9042d7023da658f030f35dae7f28dcdbf24a6f45390073785f 4800512
a5d6bef0e74b535cc11479c2528f8058ae9402699236181d511b54954d7a205d 37748736
a719287beaee973e1926fedaebadd7434d7f77a88d531b84cd71d051898e4f99 7444659
a8f5d9a933549666b6e5070efdde08bed5b37bc492d76ed2955ce01cead662f4 2479786
a9624ad50037e49f5d2e9ba37d079ba4c71341745649e43841ea9612fc21c089 37748736
ac8c8a6e727596136469f29ad5354292ddac589c7c8be1aa1ebf8f2aa0029afd 7616512
b2d24e6c1f09a57c20340b70c70cd0c7370c13b9e6f29d319bc4ed184a52118b 37748736
b3020e22ca6cedfd6d4a2b9fce8a7b84f27a827cf6eadda410d6d5ddfddcebf1 37748736
b4b1dd8e3e851247afb29f735214c8ebcca9d45e2304697dbbe9fe959c818abf 37748736
b4e0b27a7c6f8766c8a823d0f49b18a0578b9aaefa7f4e51f4d7623dd041eff9 37748736
b500680f831dfbd3899a8b242d8e62a7e2f4258ab537c205ae4bab9545fb8724 4800512
b6094679828bdebfd6a87a009c4be707b4bd76b1ac324455bd79f87a2ac4628c 37748736
b7f41cc1f4c07dd2ac713b6294507c73d40bcecdd0b52625b9bd3f1c620fbf9b 37748736
b89648901a7ca419fe45ca973b7b7d2b7416214bcb0dcf17a5a5b93ecc097e5b 4800512
b8b4a9a7aac26e7f122b13d24d012e3a9215feae6acc918e80473d5595ce49cc 37748736
b9b131c9128e81fb2ec413c38c3ce2f257e3c98afceee0b7ec30475803120617 37748736
bbc52f76d5ccbd414f95090e4e1243c45a31fe17f23626f9d35f4669c5f9ebdc 37748736
bc6da4483a9d7f4c2f10270e5d10f86f4da8414a8a12af0c1cb840c1b7da0a69 10878976
bda23166783260774d1de37839a9f2f78e8a9a896ecdf18752341e5973893123 37748736
bdadca3a7919eab3c427646c213188075643a9f66a3e8650949d0f0e3d66f8c5 4800512
be5ea0fe68fa02b0a1c9d5ea89dd9f3cc8b3d147971fde12ef9d420c4d716b5d 37748736
be612d277457423a102b0beae42e4e584205515e6629c7b0ef514ab62761e18c 37748736
c10543aefa4731463b7a1d0b2beeb58eb2f886d33fad81d1940e9ad6ffa7b27c 37748736
c44a102ce226dd02cf26eb496f302a2e661ce9e59b86dc3d222f1d4c389aa70b 8212480
c45bd087ff8dcb62963e60d84f54b868de44b3c8b937e5dbb0f99a8cdefc2c90 3239085
c48ebb9c4718278d4d2328ecce253e4332f13ffa145245d3710f177bf325318d 37748736
c5fe081479306e4c3e80fd7e9a2340c89eceae2eca92ac655bd833b99a39e298 7600677
c7285d6a6a75f4147008a27563cca9de3442eefa0d92d5352c028c6ff1a77d75 37748736
cb74f57e07bb0d3fc41a5b5a934f12b1e6b217e7fb1c5ea019bf643e20acef5c 37748736
cc20c83b71e5d96ad9ab7d599a8e6147763c803d67971dddd2b743a72ae0aafa 37748736
cc22b9353ce2b7cf0e36c3ba64bec97dfa91076cf5b89c91ef40e31fa62953f7 37748736
cc816e454906758bfcae14ef41ede98cfdf09b26d6e32d65422fe0c67da125e9 4800512
cff79d83c7c85999f1c94de24a2e33451b745b8e6d3ea0b7f485270a4e8b0967 37748736
d01e6031c1fd7146acd6b4df646655b30be0dc163f9b1f34b4a9369c20204960 37748736
d117440fb7a7b05a56039aa680be7270009b56cdbf09e8d661e3f248cf0ef05b 37748736
d24ea17f8862d475e57b61de66bb7472da62cebc0a2e610a0a4d79938ce1fedb 37748736
d3f9fb7dcee23f91da660cf7f98165ebe245bbe46ccaabe2dfbf216d7d181ff6 315392
d6b0e699b63ab3919022ce77ec12d77e08e9be3948dd10a3de0a16e7672a8272 37748736
d73b090b01914f16566b2b27d803b21339ea83e4bdb6a942b61e4aaf1dfb9563 37748736
d753495b840c782ea813f2bbf061d6169160c33c4770f069514ddc8e358768dc 7616512
dbd01d5c57a3b74bbbf3582a8dbb94ab4fa87d8661ba1b04a70d0fd0c408bd4a 37748736
e17e856c49fc2304b6b01dc665ee66641fcc2cbc9c9096602d985ccd4156c31f 7439601
e338cd0c543becba52e5bb3a183f611e052396b6bba9c2ed10237ece9b2bfe13 37748736
e3dc8e9db546407c6e41f3c0f0d3c2ca2f8e59e3c4641b56e2a098ce7bffebae 6861057
e51117021d1f8500f261924fcf99ded8ab54439ebad707f53ad3b576d9a3aa58 10090496
e55cdbe363e70341eb969bc826feeea3692c12e4a4fb306ccc1313bae5f77336 7338972
e614ccf8c77566472946403fa91c8924a1452537d75a20a37fc4dca92f6b2141 37748736
e648ea85197da2eb5ddb9c69f1374a58d8994362a9a23e62499453d27c214fda 37748736
ebfc3ee7ca7f8e31bd083a383de0d1ea2ebbd5e902d7fd70844fec7e0f7e0f04 71303168
ec0a5d5fe2ddc9acfbd6fa4ca066021e1343b300110da28abfb6b58aab193919 7616512
edbd203060b5032af315f9178e81de8bbdb9a0c69822bbd915f59a4eae230883 37748736
ee4a696c6c65a48ac65a6e907e8975725f2c4b173d339522553d7dd2d54a7e17 2479809
ef24d97599d195d483ecdcbd5c4173177fca62f6631c4fddabee8d0214404ff7 5957632
f3a19d86bd8abd9e4aed39253e689f6dd45bb6a5e5c2d23f1f68ea939df8561e 37748736
f47461650951864b02a6922ec01f609baf39ebf9f44cd9cdbcf4e10e26edafb8 4800512
f5694bfc987066e0c6607f1f433c18a7ef15eafa44846269660ff53b5f961fef 4800512
f65d5e69f7f3246e3c49576efd17f1e004af663e79fb9c1d2505ac21e44c94f3 8212480
f7fd124bfb8f063cab59d32f3ecebc2a7d21008efabec9a854f1cba43c9f7e6d 37748736
f812c476b1f0b370b9010931fad65f8db049971af2491e09439529233a0626af 8212480
fb7479d6787a44d210a0ec730a39fbd0697194b70b9bda6d0b3e0c0101765a36 37748736
'@ -split "`r?`n") {
  $h, $sz = $baris -split ' '
  if ($sz) { $script:KnownBad += @{ Sha = $h; Size = [long]$sz; Name = 'Kontainer umpan disk virtual atau arsip (registri Kaspersky & MyCERT)' } }
}

# Program sah bertanda tangan digital yang disalahgunakan untuk DLL sideloading atau mematikan antivirus di luar folder vendornya.
$script:AbusedLegit = @(
  @{ Sha = '1c5129b4d63f2d5252b5b02a0a7d655dac3b6eac23dd4ed92b4dd55f243387ff'; Size = 18248;    Name = 'ardrv.sys (OPSWAT, disalahgunakan mematikan antivirus)'; Vendor = 'OPSWAT' }
  @{ Sha = 'f130c20c0e4f1bf184514efc658c4bdcccba4816204426ef0eead0ff77acc516'; Size = 17744;    Name = 'ardrv.sys build 2 (OPSWAT, disalahgunakan mematikan antivirus)'; Vendor = 'OPSWAT' }
  @{ Sha = '04bdcd0c70fb07e1c551be3078cf0e82cf53dd4dba3752b74e5db4a715933d16'; Size = 107160;   Name = 'RCFlCtrl.sys (driver SGA Solutions disalahgunakan mematikan antivirus)'; Vendor = 'SGA Solutions' }
  @{ Sha = '0b4c5a2d24810748de8ce6fb3d6a3e8acd0305272d6425fa054632410d23ec80'; Size = 17744;    Name = 'ardrv.sys build 4 (OPSWAT, disalahgunakan mematikan antivirus)'; Vendor = 'OPSWAT' }
  @{ Sha = '9f326ede322930a7d5e149fa8720802b0623c1972dc54e41a2a73608fb6810dd'; Size = 17224;    Name = 'ardrv.sys build 3 (OPSWAT, disalahgunakan mematikan antivirus)'; Vendor = 'OPSWAT' }
  @{ Sha = '72d0b5615b996cbb01b1ca139e627079094f734da48a0435ffd8480a25d0a258'; Size = 57576;    Name = 'MonProcess.sys (driver rentan Honor disalahgunakan mematikan antivirus)'; Vendor = 'Honor' }
  @{ Sha = 'eb57b6db9b6876a51c7bc05ef011adcf0909a7351da8a329d6a1aee52a286459'; Size = 30320;    Name = 'BootRepair.sys (driver rentan Lenovo disalahgunakan mematikan antivirus)'; Vendor = 'Lenovo' }
  @{ Sha = 'c74f55247aa2c72001024bd977c869cb5adce6f8604a4d32329f015b73ae2a49'; Size = 1994600;  Name = 'KafanInputService.exe (inang sideload)'; Vendor = 'Kafan' }
  @{ Sha = 'f712c2a8b4abf2e299a2b480020333deb0f43364e9686cda78b1243c62e4830d'; Size = 102536;   Name = 'KuGou active_desktop_launcher.exe (inang sideload)'; Vendor = 'KuGou' }
  @{ Sha = '3e82ef738e1b91bb99e4fb30948cbc4c2ae3b2e60e4b3f783ba6dd7da4b3ee08'; Size = 562960;   Name = 'OBS obs-browser-page.exe (inang sideload libcef.dll)'; Vendor = 'obs-studio' }
  @{ Sha = '4cc729b554326ccc62205d46b95353dcb34cadf095b904e941814e902e0925b2'; Size = 969608;   Name = 'VLC vlc.exe 3.0.21 (inang sideload libvlc.dll)'; Vendor = 'VideoLAN' }
  @{ Sha = 'b2ee510d0b5012487dee143b459e4e2fcfb758960d3fe7ec4743552bc91be9e2'; Size = 211136;   Name = 'ArphaSDK arphaCrashReport.exe (inang sideload ARPHADUMP.DLL)'; Vendor = 'Arpha' }
  @{ Sha = '23dfe3c02f083bae6e8a8aab0d7b96f9961c930f9208b48e6245033105b58afa'; Size = 1047520;  Name = 'UltraViewer_Desktop.exe (inang sideload msvbvm60.dll)'; Vendor = 'UltraViewer' }
  @{ Sha = '1688fe4698c45680851f5d90aff71fffdccb19c1b283a8c10cbc729c8efca7d8'; Size = 227688;   Name = 'Microsoft topoedit.exe disamarkan jadi dokumen (sideload tedutil.dll)'; Vendor = 'Windows Kits' }
  @{ Sha = 'e0ee8df47283ea4b1db8662dc7409b9069753de14754258b761c40b4e0cb19c2'; Size = 5798000;  Name = 'Glorylogic True Burner disamarkan jadi dokumen (sideload badata_x64.dll)'; Vendor = 'True Burner' }
  @{ Sha = '86cc4d3f1c4aaeb8f1d94087161f17f20abb136c5e653f6f2349f32c2f0a5e92'; Size = 2812400;  Name = 'Edge notification_helper.exe disamarkan jadi dokumen (sideload dbghelp.dll)'; Vendor = 'Microsoft\Edge' }
  @{ Sha = '92f68fc7f6d0f544a750bf67b4903d1a4062d1372b7f98ab5c2f698eb61359bb'; Size = 33297920; Name = 'UEMSAgent.msi 6.0.3 dari umpan WhatsApp'; Vendor = 'ManageEngine' }
)

if ($env:WAZIP_TEST_IOCS -and (Test-Path -LiteralPath $env:WAZIP_TEST_IOCS)) {
  $ekstra = Get-Content -Raw -LiteralPath $env:WAZIP_TEST_IOCS | ConvertFrom-Json
  foreach ($e in @($ekstra | ForEach-Object { $_ })) {
    $entri = @{ Sha = $e.Sha.ToLower(); Size = [long]$e.Size; Name = $e.Name; File = $e.File }
    if ($e.Vendor) { $entri.Vendor = $e.Vendor; $script:AbusedLegit += $entri } else { $script:KnownBad += $entri }
  }
}

$script:PersistRegex = '\\Explorer\\thumbcache_[^\\]+\\|\\Microsoft\\DeviceSync\\[^\\]+\.exe|\\(Roaming|Local)\\Overlord\\|\bovd_[0-9a-f]{12}\.exe|\\Users\\Public\\Libraries\\.+\.(exe|dll)|\\AppData\\Local\\[0-9A-F]{16}\\|\\AppData\\Roaming\\Microsoft\\Windows\\System\\[^\\]+\.exe|rime\.dll|_vmclientcore@16|KafanInput|vcRuntimeMinimum_x86\.exe|\\H\d{8,}\.exe|ZyArk|\\ardrv\.sys|\\AppData\\Roaming\\Microsoft\\Update\\[^\\]+\.exe|active_desktop_(launcher|render)|Add-MpPreference|eneio64\.dat|plcc3a\.dat|-m\s+appclient|\\appclient\\python\\|HealthApp-[0-9a-f]{6}\.bat|\\ProgramData\\MicroPoint\\|WinCombo\.exe|CRClient\.dll|\\Toolkit\\winhttp\.dll|webview2_integration\.exe|encrashrep\.dll|\\ProgramData\\WindowsData\\|ExceptCatch\.dll|\\QNWallpaper\\|\\msvc-rt14\\|NtHandleCallback\.exe|\\(XiaoH|rwdriver|kabuto)\.sys'

# Mencakup pola umpan regional (Indonesia, Malaysia, Singapura, Brasil, Jepang, India) pada kontainer disk atau arsip terstruktur.
$script:LureRegex = '^(Click here to view.*\.(zip|vhd|vhdx)|Notice.*\.vhdx?|(PDF|DOC|CRY)_[A-Z0-9-]{3,8}_20\d{12,13}\.(zip|img|iso|exe|vhd|vhdx)|20\d{6}[.-]MYS20\d{2}Y\d{4}[A-Z0-9]{4,6}\.(zip|img|iso|vhd|vhdx)|(RES-20\d{6}_\d{6}|ORCAMENTO_\d{6}|COMPROVANTE_20\d{6}_\d{6}|ComprovanteSantander-[\d.]+|NEW-20\d{6}_\d{6}-PED_[0-9A-F]+|DOC-\d{8}_[0-9A-F]{8})\.(zip|lnk)|20\d{12}-[0-9A-F]{14}\.zip|SENARAI ?DOKUMEN.*\.zip|.+\.(vhdx?|img|iso)\.zip|(LHDN|DJP|CORETAX).*\.(iso|img|vhdx?)|Open_to_view.*\.(iso|img)|TAX_[A-Za-z0-9]{6,}\.img(\.zip)?|SSM-\d+\.img(\.zip)?|20\d{6}[0-9A-F]{8}\.(zip|exe|img|iso|vhd|vhdx)|20\d{6}_\d{6}_\d{4}\.(zip|img|iso|vhd|vhdx)|Financial_Report_20\d{6}_PDF\.\d+\.(zip|exe|img|iso|vhdx?)|\d{14}(\.[0-9A-F]{3})?\.(img|iso|vhdx?)|[A-Z.]{3,9}[.-]Number[.-]20\d{10,12}\.(img\d?|iso|vhdx?)|(IMPS|UTR|TWV)_\d{3,4}-\d{1,2}-20\d{2}\d*(\.[0-9A-F]{3})?\.(img|iso|vhdx?)|20\d{12}\.[0-9A-F]{12}\.zip|SOA\d*\.(img|iso|vhdx?)|WA-[A-Z0-9]{5}-\d{3}-\d{6}.*\.(zip|img|iso|vhdx?)|MYS20\d{2}C\d{3}V[A-Z0-9]{3}\.(zip|img|iso|vhdx?)|Reconciliation[ _-]?Invoice.*\.(zip|img|iso|vhdx?)|Rekonsiliasi[ _-]?Akun.*\.(zip|img|iso|vhdx?)|(Faktur[ _-]?Pajak|Bukti[ _-]?Transfer|Surat[ _-]?Panggilan|Tagihan[ _-]?Pajak).*\.(vhdx?|img|iso|exe)|E-statement\d*\.(img|iso|vhdx?)|RT\d{10}\.\d{3}\.img|.*_[CD]\d{10}(_.*)?\.(zip|exe|img|iso|vhdx?)|Notis_Penalti_\w+\.(zip|exe)|Notis[ _-]?Denda.*\.(zip|vhdx?|img|iso|exe)|TBK[-_]?\d{4,8}(_\d+)?\.(zip|exe)|SENARAI DOKUMEN\d*\.(zip|exe)|MyInvois_e-Invoice_INV\d+\w*\.(zip|exe)|e-Invoice_INV\d+_.+_Validated[\w-]*\.(zip|exe)|(TDS_Penalty_S\d+\w*_PAN_|GST_Non_Filing_Notice_|ITR_Scrutiny_\d+_Notice_PAN_).*\.(zip|exe|img|iso|vhdx?)|Common_Offline_Utility_ITR-.*\.(img|iso|vhdx?)|\u6240\u5F97\u7A0E.*\u7D0D\u7A0E\u901A\u77E5\u66F8\d*\.(zip|exe))$'

$script:OverlordRegex = '(?i)\\Explorer\\thumbcache_[^\\]+\\|\\AppData\\Roaming\\Microsoft\\DeviceSync\\|\\AppData\\(Roaming|Local)\\Overlord\\|\\AppData\\Local\\Temp\\(Overlord(virtualDriver)?|ovld_[^\\]+)\\'
$script:ExclProcRegex = '(?i)^(QtsUpdater|svchost|rundll32|powershell|cmd|wscript|cscript|mshta|regsvr32|explorer)\.exe$'
$script:ExclPathBadRegex = '(?i)^[a-z]:\\Windows\\Temp(\\|$)|\\system32\\config\\systemprofile\\AppData(\\|$)|^[a-z]:\\[a-z]+_\*$|^[a-z]:\\ProgramData\\(CompanyTools|Microsoft\\DeviceSync)\\?$|\\Common Files\\NSEC\\'
$script:ExclProcBadRegex = '(?i)\*|\.dll$|^(svchost_update|svcruntime_x64|SCLoader_x64|ghost_x64|TestRun_x64|white_notepad_download|svcagent|EventLog|SkinInstaller|SynTPHelper)\.exe$'

$script:C2Ips = @(
  '134.122.155.188', '103.59.101.28', '85.137.60.92', '103.97.131.121', '149.104.24.197', '143.92.61.212',
  '134.122.128.120', '134.122.155.183', '38.207.172.161', '45.64.52.252', '45.207.219.46', '134.122.155.135',
  '134.122.155.148', '14.128.53.155', '45.202.1.249', '108.187.37.85', '108.187.42.63', '207.56.138.28',
  '45.118.133.203', '154.82.81.205', '154.82.81.192', '108.187.41.221', '103.20.195.147', '45.207.231.94',
  '45.207.231.107', '160.124.9.103', '109.176.30.141', '202.61.160.208', '202.61.160.202', '202.61.160.201',
  '202.61.160.160', '202.61.160.137', '38.55.151.63', '61.18.208.27', '202.61.160.203', '202.61.160.145',
  '137.220.205.167', '137.220.205.162', '137.220.224.63', '103.140.154.117', '206.238.68.33', '43.224.224.151',
  '165.154.254.44', '23.227.203.148', '77.111.101.169', '23.227.203.179', '140.99.164.81', '92.246.130.15',
  '202.61.85.151', '202.61.85.179', '202.61.85.173', '202.61.85.47', '87.84.204.93', '156.251.11.79',
  '137.220.152.244', '154.213.180.91', '137.220.153.147', '202.146.222.95', '202.61.157.33', '202.61.160.183',
  '101.33.117.120', '143.109.37.187', '47.243.109.132', '204.194.50.231', '143.92.37.168', '103.45.66.18',
  '192.253.225.173', '154.201.87.124', '191.96.224.96', '38.91.115.114', '8.210.25.225', '95.40.29.190',
  '16.163.105.153', '183.90.186.193', '52.128.226.74', '154.83.17.175', '45.204.2.166', '27.124.41.218',
  '27.124.41.182', '156.234.7.51', '134.122.204.75', '143.92.40.187', '192.229.81.104', '192.229.87.179'
)
if ($env:WAZIP_TEST_C2) { $script:C2Ips += $env:WAZIP_TEST_C2 }

$script:C2Domains = '(?i)(^|\.)(fetish-friends\.com|3mkorealtd\.com|sudsmama\.com|woopami\.com|ilptour\.com|petitechanson\.com|doublemobile\.com|mcagov\.cc|roldco\.com|kcii2\.com|haijing88\.com|ggwk\.cc|yuxuanow\.top|itdd\.club|xzghjec\.com|gov-a\.(work|fit|club)|gvo-b\.club|gov-c\.club|govk\.club|swjc2025bjkb\.cn|2025swmm\.cn|zapgrande\.com|sorvetenopo(a)?te\.com|sorvetenoopote\.com|sorvetenopotel\.com|etenopote\.com|expa(h)?nsiveuser\.com|expansivebot\.com|imobiliariaricardoparanhos\.com|casadecampoamazonas\.com|bravexolutions\.com|adoblesecuryt\.com|saogeraldoshoping\.com|baskwms\.top|msopsa\.top|shoppes\.help|shaaslong\.one|baoxis\.cc|kammwv\.cc|azuheq\.s3\.ap-southeast-1\.amazonaws\.com|d156sk07toobyl\.cloudfront\.net|neescil\.top|velthora\.top|sinjiabo-1398259625\.cos\.ap-singapore\.myqcloud\.com|(bafauac|9ding)\.s3\.ap-southeast-1\.amazonaws\.com|(baolongwes|sdcwww)\.oss-ap-southeast-1\.aliyuncs\.com|(baoyuw2s|hksha3|sjdkjj23|xijkwm2|yifubafu)\.s3\.ap-southeast-1\.amazonaws\.com|(caiwuascw|facaia)\.s3\.us-east-005\.backblazeb2\.com|khltt1\.club|lsf168\.club|pxxjbh\.club|liyunee\.top|articio\.top|kyur7oz\.top|uykb10\.club|gntr30\.club|kufp16\.club|txpfproxy\.vip|jksdjkjs\.cc|shougong9\.com|thinnected\.com|tax(cerf|low|gg|zz|yy)\.top|fadaoxiao\.s3\.us-west-004\.backblazeb2\.com|xqwmwru\.top|360sdgg\.com|ef971a42\.workers\.dev|mxtestacionamentos\.com|uuuucome\.com|laosjdhd\.cn|xxxjjj250711\.com|twsww\.xin|cn-hk-oss-vip\.com|fafadownload\.com|haccrt\.top|mwkwnnn\.click|cakkaao\.com|tttkkkssww\.com|devin-us\.com|devin-hk\.shop|hasil-?gov-my\.shop|hasilgov-my\.my\.id|mida\.cam|midaoity\.my|mhftee\.my\.id|wwcvda\.my\.id|satgob-mx\.shop|mjdou\.vip)$'
$script:RmmC2Domains = '(?i)(^|\.)(adswre\.cfd|trews\.cfd|adsaw\.cfd|swedcorry\.stefneyv\.com|ojsuyw\.niyari\.org|bunstar\.harej\.si|sdfghj\.rd-team\.ru)$'
$script:ExeLureRegex = '(?i)^(Statement|Tax-\d{8,}|Review the file|BillReceipt|statement verify ?|Click File|GST ?Suvidha|Related material|MCA-Ministry|RemoteInstaller_[\d_]+_\w+|Open_to_view|TaxFiling|Notice from Tax Depart\w*)\.exe$'
# Menangkap penyamaran ekstensi ganda (misal Tagihan.pdf.iso, Surat.docx.exe, Nota.pdf   .scr) dan nama telanjang seperti pdf.iso / docx.exe.
$script:DoubleExtRegex = '(?i)(\.(pdf|doc|docx|xls|xlsx|csv|ppt|pptx|rtf|txt|odt|ods|jpg|jpeg|png)\s*\.(exe|scr|com|pif|bat|cmd|vbs|vbe|js|jse|wsf|hta|ps1|msi|lnk|iso|img|vhdx?)|^(pdf|docx?|xlsx?|pptx?|csv)\.(iso|img|vhdx?|exe|scr|com|pif|bat|cmd|vbs|vbe|js|jse|wsf|hta|lnk))$'
$script:StageRegex = '(?i)\\AppData\\Roaming\\Microsoft\\(Update|Windows\\System)\\[^\\]+\.(exe|dll)$'

$script:RmmTools = [ordered]@{
  'AnyDesk' = '^anydesk'; 'TeamViewer' = '^teamviewer'; 'RustDesk' = '^rustdesk'; 'HopToDesk' = '^hoptodesk'
  'ToDesk' = '^todesk'; 'SunLogin (Oray)' = '^(sunlogin|orayremote)'; 'GotoHTTP' = '^gotohttp'; 'UltraViewer' = '^ultraviewer'
  'ScreenConnect / ConnectWise' = '^screenconnect\.'; 'Splashtop' = '^(splashtop|strwinclt|srserver|srmanager|sragent)'
  'SimpleHelp' = '^(simplehelpcustomer|simpleservice)'; 'Atera' = '^ateraagent'; 'MeshCentral' = '^meshagent'
  'Tactical RMM' = '^tacticalrmm'; 'Remote Utilities' = '^rut(serv|view)'; 'Ammyy Admin' = '^ammyy'; 'AeroAdmin' = '^aeroadmin'
  'Supremo' = '^supremo'; 'Zoho Assist' = '^(zaservice|zmagent)'; 'NetSupport' = '\\netsupport\\'; 'Action1' = '\\windows\\action1\\'
  'Ping32' = '^nsecrts'; 'AnyViewer' = '^anyviewer'; 'AweSun (AweRay)' = '^(awesun|aweray_remote)'
  'MSP360 RMM' = '^rmm\.agent(\.launcher)?\.exe$'; 'Faronics Deploy' = '^faronicsdeployagent'
  'Chrome Remote Desktop' = '\\chrome remote desktop\\'
}

$script:CnRmmSigners = [ordered]@{
  'ToDesk' = 'Hainan YouQu Technology'
  'Ping32' = '\u5c71\u4e1c\u5b89\u5728|Shandong Anzai'
  'IP-guard' = 'Guangzhou TEC Solutions|T\.E\.C Solutions \(G\.Z\.\)'
}
if ($env:WAZIP_TEST_CNSIGNER) {
  foreach ($cnT in $env:WAZIP_TEST_CNSIGNER -split ';') { $cnK, $cnV = $cnT -split '=', 2; $script:CnRmmSigners[$cnK] = $cnV }
}

$script:BrowserRoots = @(
  @{ Name = 'Chrome'; Dir = 'AppData\Local\Google\Chrome\User Data'; Proc = 'chrome'; Policy = 'Google\Chrome' }
  @{ Name = 'Edge'; Dir = 'AppData\Local\Microsoft\Edge\User Data'; Proc = 'msedge'; Policy = 'Microsoft\Edge' }
  @{ Name = 'Brave'; Dir = 'AppData\Local\BraveSoftware\Brave-Browser\User Data'; Proc = 'brave'; Policy = 'BraveSoftware\Brave' }
  @{ Name = 'Opera'; Dir = 'AppData\Roaming\Opera Software\Opera Stable'; Proc = 'opera'; Policy = $null }
)

$script:TempZipRegex = '(?i)\\Temp\\([0-9a-f]{8}-[0-9a-f-]{27}_[^\\]+\.zip[^\\]*|wpscompress|7zO[0-9A-F]+|Rar\$[^\\]+)\\'
$script:VbsLureRegex = '(?i)(?<![a-z])(Statement|Debt|Hutang|Tagihan|Faktur|Pajak|Coretax|DJP|Bukti ?Transfer|Undangan|Surat ?Panggilan|Laporan ?Keuangan|Slip ?Gaji|BPJS|Bea ?Cukai|Outstanding|Balance Sheet|Financial ?Report|Penyata|Invoice|Invois|Payment|Billing|Sila semak|Promissory|Reconciliation|Rekonsiliasi|Acknowledg|Application ?form|Income Tax|Cukai|Work Snapshot|Salary|Gaji|Claim|Tuntutan|LHDN|KWSP|EPF).*\.(vbs|vbe|js|wsf)$'
$script:DevPathRegex = '(?i)\\(node_modules|\.git|\.vscode|\.cursor|\.npm|site-packages|bower_components|vendor)\\|\\AppData\\Roaming\\(npm|Code|Cursor)\\|\\AppData\\Local\\Programs\\'
$script:SymNameRegex = '([{}()\[\]@#!%&+=~,`''^$;][^\\]*){6}'
$script:PubSymRegex = '([{}()\[\]@#!%&+=~,`''^$;][^\\]*){4}'
$script:ArchRiskRegex = '(?i)\.(vhdx?|iso|img|vbs|vbe|js|jse|wsf|lnk|exe|msi|scr|bat|cmd|hta|ps1|com|pif)$'
$script:RandDirRegex = '(?i)^(\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?|[0-9a-f]{12,20}|hs[0-9a-f]{6,10})$'
$script:MeSvcRegex = '(?i)^(MEARW?Service|MEARWFltDriver|DCFAFilter|uesAgentService)$'
$script:MeRegKeys = @('HKLM:\SOFTWARE\ManageEngine', 'HKLM:\SOFTWARE\WOW6432Node\ManageEngine', 'HKLM:\SOFTWARE\AdventNet', 'HKLM:\SOFTWARE\WOW6432Node\AdventNet')
$script:IfeoSecurity = @('MsMpEng.exe', 'MpCmdRun.exe', 'NisSrv.exe', 'MpDefenderCoreService.exe', 'MsSense.exe', 'SecurityHealthService.exe', 'SecurityHealthSystray.exe', 'SecHealthUI.exe', 'smartscreen.exe', 'MRT.exe')

$script:IpgFileNames = @{
  S32 = ('DocTraverser64.dll DtActionFrame64.dll DtComFrame64.dll dtframe64.dll dtsframe64.dll enumiacc264.dll Fm_GzipDLL64.dll' +
          ' funcextv64.dll ifocmsdll64.dll ippcap.dll OBtEmulator64.dll ocpframe64.dll OnacAgent.exe orcshk364.dll outlka23.dll' +
          ' PathCvrt64.dll SaveAsFileCheck64.dll SD7z64.dll SD7zArchive64.dll sdagent64.dll sdcontext64.dll SDEncryptionAPI64.dll' +
          ' sdfattr64.dll sdfileicon64.dll SDGuarder64.exe sdiskcontext64.dll sdviewer64.exe snapb2p64.dll SoftwareIdentify64.dll' +
          ' TAuxMod64.dll TFloatTip64.dll TFollowWnd64.dll thooksv364.dll TIjtDrvd64.dll TMailHook64.dll TnfcapInst64.dll' +
          ' tpdfium64.dll TPDFViewer.exe TPLRFrame64.dll trmenushl64.dll tsafedoc64.dll TSafeETAddin64.dll TSafeExcelAddin64.dll' +
          ' TSafeFileFollow64.dll TSafePPTAddin64.dll TSafeVisioAddin64.dll TSafeWordAddin64.dll TSafeWPPAddin64.dll' +
          ' TSafeWPSAddin64.dll TSecBxCore64.dll TSecBxHk64.dll TSecBxMain64.dll TSenceMod64.dll TWaterMask64.dll winahdcore64.dll' +
          ' winahframe64.dll winbrohca64.dll winbrosqlite3_64.dll windlgctl64.dll winencyx64.dll winhelpv364.dll winimhc364.dll' +
          ' winimhca64.dll winimhcd64.dll winimhs364.dll winncap364.dll winoauv364.dll winoauve364.dll winronce64.exe winscap64.dll' +
          ' winusrmd64.dll winwdgv364.dll wrdlv4.exe')
  W64 = ('Agt3Tool.exe bakdevctrl64.sys bakrdgv3.sys bakstec3.sys cpuidsdk.dll DocTraverser32.dll DtActionFrame32.dll' +
          ' DtComFrame32.dll dtframe32.dll dtsframe32.dll DtSSLFrame32.dll enumiacc2.dll EnumProcessModule.exe FileUpDownArchive.dll' +
          ' Fm_GzipDLL.dll funcextv.dll ifocmsdll.dll ipddraw.dll IPGFlashSDK.dll IPGuDll.dll ippacket.dll ippcap.dll IPWPacket.dll' +
          ' ITEuDllvMgr.dll LBXWebService.dll msowcnv3.dll notesoa.dll notice.wav NWHelper.dll OAgentInfoEx.exe OAgentTray.dll' +
          ' OBtEmulator32.dll ocpframe32.dll orcs3dll.dll orcshk3.dll OsdexPacket.exe OsdexViewer.exe outlka23.dll outlka2k.dll' +
          ' PathCvrt32.dll PerformanceTool.exe SanyWSProxy.dll SaveAsFileCheck2.dll ScreenCaptureDX32.dll SD7z.dll SD7zArchive.dll' +
          ' sdagent.dll sdcenter.dll sdconsole.exe sdcontext2.dll SDEncryptionAPI.dll sdfattr.dll sdfileicon2.dll SDGuarder.exe' +
          ' sdhelper2.exe sdiskcontext2.dll SDPicViewer.exe SDTransformer.dll SDTransformReader.dll sdviewer.exe SMIuDll.dll' +
          ' snapb2p.dll snapdos.dll SoftwareIdentify.dll SSLServer.dll TAppAccess.dll TAuxMod32.dll TFloatTip.dll TFollowWnd32.dll' +
          ' TFsdFrameCore32.dll THlpDrvd32.dll thooksv3.dll THttpServer.exe TIjtDrvd32.dll TMailGateway.dll TMailHook.dll' +
          ' TnfcapInst.dll ToaChk32.dll tpacket.vxd tpacketd.dll tpdfium32.dll TPDFViewer.exe TPLRFrame32.dll trmenushl.dll' +
          ' tsafedoc2.dll TSafeETAddin.dll TSafeExcelAddin.dll TSafeFileFollow32.dll tsafenet.dll tsafenetx.dll TSafePPTAddin.dll' +
          ' tsaferar.exe tsafetszc.dll TSafeVisioAddin.dll TSafeWordAddin.dll TSafeWPPAddin.dll TSafeWPSAddin.dll TSDFmt32.dll' +
          ' TSDMnt32.dll TSecBxCore32.dll TSecBxHk32.dll TSecBxMain32.dll TSecuDesktopReceiver.exe TSenceMod32.dll' +
          ' TTPAntivirusExt.dll TUserSystem32.dll tvdmount.dll TWaterMask32.dll TWfpFrame.dll TydExt.dll UDiskIDDLL.dll' +
          ' uihelper32.exe WFirewallV.dll winahdcore32.dll winahframe32.dll winbrohca.dll winbrosqlite3.dll windlgctl32.dll' +
          ' windlgctrl32.exe WindowsUpdateAgent20-x86.exe WindowsUpdateAgent30-x64.exe winencyx.dll winhad9k.dll winhad9u.dll' +
          ' winhaf9k.dll winhaf9u.dll winhelpv3.dll winimhc3.dll winimhca.dll winimhcd.dll winimhs3.dll winncap3.dll winncap332.dll' +
          ' winncap3x.dll winoacnac.dll winoacsgw.dll winoactasc.dll winoaEDI32.dll winoaIEWndhlp32.dll winoatmm.dll winoatmm2.dll' +
          ' winoauv3.dll winoauve3.dll winoav3.dll winronce.exe winscap32.dll winsciter32.dll WinTransfer.exe winusrmd.dll' +
          ' winwdgv3.dll wlfunc.dll wrdlv4.exe')
  DRV = ('ipnpf.sys TFsdframe.sys tfsfltdrv.sys THlpDrv64.sys TIjtDrv64.sys tnfcap.cat tnfcap.sys TNullFilter.sys TPacket7.sys' +
          ' tpacketv.sys TProbeDrv.sys TSDDrv64.sys TsdEncrypt.sys TsdEncryptMF.sys TsdLogDrv.sys TSecBxFltMF.sys tvdisk.sys' +
          ' TWfpFrame.sys')
  CFS = ('Agt3Tool.exe PolicyImportTool.exe systecv3.exe windevctrl64.exe winrdgv3.exe winwdgsvr.exe')
}
$script:IpgSvcNames = @('.Winhlpsvr', 'TFsdframe', 'TFsfltdrv', 'THlpDrv', 'TIjtdrv', 'tnfcap', 'TNullFilter', 'TPacket7', 'TSafeDisk', 'TsdEncrypt', 'TsdEncryptMF', 'TVDisk')
$script:IpgNetSvc = @{ 'tnfcap' = 'tnfcap.sys tnfcap.cat'; 'TPacket7' = 'TPacket7.sys' }
$script:IpgNetComp = @{ 'tnfcap' = 'TNFCAP'; 'TPacket7' = 'tpacket7' }

# Penjelasan dan saran tindakan untuk temuan tingkat PERINGATAN (tidak dihapus otomatis oleh program).
$script:WarnHelp = @(
  ,@('diunduh dari WhatsApp Web', 'File ini diunduh dari WhatsApp Web, jalur masuk utama malware ZIP WhatsApp.', 'Jika Anda tidak meminta file ini atau ragu dengan pengirimnya, hapus file tersebut. Jika telanjur dibuka dan berisi program atau VHD, jalankan mode pembersihan.')
  ,@('Program malware pernah berjalan', 'Catatan Windows menunjukkan program malware ini pernah dijalankan di PC ini, meski filenya mungkin sudah terhapus.', 'Jalankan pembersihan (ketik Y), ganti password mobile banking/email dari HP, dan pertimbangkan instal ulang Windows.')
  ,@('Servis dipasang dari folder persembunyian', 'Rekam jejak lama menunjukkan malware pernah memasang driver pemati antivirus di PC ini, namun filenya kini sudah tidak ada.', 'Jika tidak ada temuan merah [BAHAYA] lain, malware aktif sudah terangkat. Nyalakan kembali Windows Update dan ganti password penting dari HP.')
  ,@('ManageEngine milik peretas', 'Program ini dipasang sebagai servis hampir bersamaan dengan ManageEngine milik peretas.', 'Jika Anda atau tim IT kantor tidak mengenali program ini, hapus lewat Settings > Apps > Installed apps.')
  ,@('Defender mendeteksi', 'Windows Defender pernah menangkap ancaman di PC ini dalam 30 hari terakhir.', 'Jika namanya mengandung ValleyRAT, Winos, Rozena, atau Trojan, anggap PC pernah terinfeksi: jalankan pembersihan dan ganti semua password dari HP.')
  ,@('Servis Windows Event Log mati', 'Layanan pencatat riwayat Windows mati, sering dimatikan malware untuk menyembunyikan jejak.', 'Ketik Y saat ditanya agar program menyalakannya kembali.')
  ,@('perlindungan real-time pernah dimatikan', 'Perlindungan langsung Windows Defender sempat mati.', 'Pastikan sudah aktif kembali di Windows Security > Virus & threat protection > Manage settings > Real-time protection: On, lalu jalankan Full scan.')
  ,@('Pengecualian Defender ditambahkan', 'Ada program yang memerintahkan antivirus mengabaikan folder atau proses tertentu.', 'Jika bukan Anda yang menambahkan, hapus di Windows Security > Virus & threat protection > Manage settings > Exclusions.')
  ,@('Ping32', 'Agen pemantau jarak jauh Ping32 ditemukan di PC ini.', 'Jika ini PC pribadi dan bukan dipasang kantor, jalankan ulang program ini dengan memilih PC pribadi lalu ketik Y untuk menghapusnya.')
  ,@('Firewall memblokir', 'Firewall diatur memblokir semua koneksi keluar agar antivirus gagal memperbarui basis data.', 'Jika bukan diatur tim IT, pulihkan di Windows Security > Firewall & network protection > Restore firewalls to default.')
  ,@('VulcanRAT', 'Ada file driver sementara di folder driver Windows yang polanya dipakai VulcanRAT.', 'Jika disertai temuan merah [BAHAYA], jalankan pembersihan lalu restart PC.')
  ,@('ManageEngine UEMS', 'Agen kendali jarak jauh ManageEngine ditemukan.', 'Kantor sering memasangnya secara resmi, namun di PC pribadi ini dipasang peretas kampanye WhatsApp. Pilih PC pribadi (2) lalu ketik Y untuk menghapus paksa.')
  ,@('IP-guard', 'Program pemantau IP-guard (OCular) yang dapat merekam layar, ketikan, browser, dan jaringan.', 'Tanyakan ke IT kantor apakah mereka yang memasangnya. Jika bukan, putuskan internet PC ini, cadangkan dokumen, dan instal ulang Windows.')
  ,@('Program kendali jarak jauh', 'Aplikasi akses jarak jauh (seperti AnyDesk atau TeamViewer) sedang terpasang.', 'Jika Anda tidak pernah memasangnya sendiri, hapus lewat Settings > Apps (atau gunakan Bulk Crap Uninstaller jika meminta PIN).')
  ,@('Konfirmasi izin Admin', 'Jendela konfirmasi izin Administrator (UAC) dimatikan sehingga program bisa memasang dirinya diam-diam.', 'Ketik Y saat diminta agar program menyalakan kembali UAC, lalu restart PC.')
  ,@('Server peretas diakses', 'Cache DNS menunjukkan PC ini baru saja mencari alamat server milik peretas.', 'Anggap PC sudah terinfeksi: segera putuskan perangkat tertaut WhatsApp dan ganti password penting lewat HP.')
  ,@('Windows Update dimatikan', 'Layanan pembaruan keamanan Windows dalam keadaan nonaktif.', 'Ketik Y saat ditawarkan di akhir pemindaian untuk mengaktifkannya kembali, atau ubah Windows Update ke Manual lewat services.msc.')
  ,@('Pembajakan Debugger:', 'Windows diatur menjalankan program lain setiap kali aplikasi ini dibuka (Image File Execution Options).', 'Wajar jika Anda memasang alat seperti Process Explorer untuk menggantikan Task Manager. Jika tidak, minta teknisi IT menghapus kunci registry tersebut.')
  ,@('Tidak ada antivirus yang aktif', 'Tidak ada antivirus dengan perlindungan real-time yang sedang berjalan di PC ini.', 'Buka Windows Security > Virus & threat protection > Manage settings > aktifkan Real-time protection, lalu jalankan Full scan.')
  ,@('dimatikan lewat kebijakan', 'Ada pengaturan kebijakan (Group Policy) yang memaksa Windows Defender tetap mati setelah restart.', 'Jika ini PC kantor, konfirmasi ke tim IT. Jika PC pribadi, jalankan ulang dengan memilih PC pribadi agar kebijakan tersebut dihapus.')
  ,@('Blocklist nonaktif', 'Daftar blokir driver rentan bawaan Microsoft (Vulnerable Driver Blocklist) sedang mati.', 'Aktifkan di Windows Security > Device security > Core isolation details > Microsoft Vulnerable Driver Blocklist, lalu restart.')
  ,@('DefExcl', 'Windows Defender diatur mengabaikan folder pengguna ini.', 'Hapus pengecualian tersebut di Windows Security > Virus & threat protection > Manage settings > Exclusions kecuali memang Anda yang membuatnya.')
  ,@('ekstensi|Extension', 'Browser memuat ekstensi dari folder lokal (bukan toko resmi) atau dipaksa lewat kebijakan.', 'Periksa menu Extensions di browser Anda dan hapus ekstensi yang tidak Anda kenal.')
  ,@('Selenium|chromedriver', 'Alat penggerak otomatis browser ditemukan, sering dipakai worm WhatsApp untuk mengirim spam ke seluruh kontak.', 'Jika Anda bukan pengembang perangkat lunak yang memakai Selenium, hapus folder atau file tersebut.')
  ,@('image disk \(\.iso/\.img\)|Arsip ZIP berisi image disk', 'File image disk (.iso/.img) berukuran kecil ditemukan di folder unduhan/dokumen. Kampanye malware WhatsApp marak menyembunyikan virus di dalam file .iso kecil.', 'Jika Anda tidak sengaja mengunduhnya dari situs resmi (seperti installer sistem operasi/alat bootable), klik kanan Eject bila terpasang lalu hapus filenya.')
  ,@('VHD|disk virtual', 'File disk virtual ditemukan di folder pengguna, format yang dipakai umpan ZIP WhatsApp untuk menyembunyikan malware.', 'Jika bukan Anda yang membuatnya, klik kanan Eject (bila sedang terpasang sebagai drive) lalu hapus filenya.')
  ,@('driver|Driver', 'Driver lama yang tercatat memiliki celah keamanan (LOLDrivers) dan bisa disalahgunakan mematikan antivirus.', 'Jika Anda tidak mengenali aplikasi bawaan driver tersebut, hapus aplikasinya lewat Settings > Apps.')
  ,@('rime\.dll|Hidden\+System', 'File tersembunyi beratribut sistem atau DLL mencurigakan di folder pengguna.', 'Jika Anda tidak mengenali file tersebut, hapus atau periksakan ke teknisi IT.')
  ,@('Skrip logon|interpreter skrip', 'Ada skrip yang otomatis berjalan saat masuk ke Windows atau dijalankan lewat servis dari folder pengguna.', 'Lazim pada PC kantor, namun mencurigakan pada PC pribadi jika Anda tidak pernah mengaturnya.')
  ,@('Console', 'Ada data biner mencurigakan di registry HKCU\Console, lokasi penyimpanan modul tanpa file milik Winos 4.0.', 'Jika ada temuan merah [BAHAYA] lainnya, jalankan pembersihan (ketik Y).')
)

$script:SizeIndex = @{}
$script:NameIndex = @{}
foreach ($k in $script:KnownBad + $script:AbusedLegit) {
  if ([long]$k.Size) { $script:SizeIndex[[long]$k.Size] = $true }
  elseif ($k.File) { $script:NameIndex[$k.File.ToLower()] = $true }
}
