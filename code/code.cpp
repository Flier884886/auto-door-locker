/************* 库文件 *************/
#include <ESP8266WiFi.h>
#include <ESP8266WebServer.h>
#include <ESP8266HTTPUpdateServer.h>
#include <SPI.h>
#include <MFRC522.h>
#include <SD.h>
#include <EEPROM.h>
#include <WiFiUdp.h>
#include <NTPClient.h>
#include <TimeLib.h>
#include <ArduinoJson.h>
#include <Servo.h>
#include <vector>
#include <bearssl/bearssl_hash.h>
#include <bearssl/bearssl_block.h>

/************* 硬件引脚 *************/
const int RFID_RST_PIN = 0;
const int RFID_SS_PIN  = 15;
const int SD_CS_PIN    = 2;
const int SERVO_PIN    = 5;
const int BUZZER_PIN   = 4;
const int BUTTON_PIN   = 16;

/************* A0 & 夜间自动落锁默认值 *************/
#define A0_PIN                       A0
#define AUTO_LOCK_ENABLED_DEFAULT    true
#define NIGHT_START_HOUR_DEFAULT     0
#define NIGHT_START_MIN_DEFAULT      0
#define NIGHT_END_HOUR_DEFAULT       6
#define NIGHT_END_MIN_DEFAULT        0
#define IDLE_TIMEOUT_MIN_DEFAULT     30
#define A0_THRESHOLD_DEFAULT         500
#define A0_TRIGGER_BELOW_DEFAULT     true

/************* 存储配置 *************/
#define CONFIG_FILE       "/config.json"
#define CARD_FILE         "/cards.txt"
#define EEPROM_SIZE       2048
#define EEPROM_MAGIC      0xA5
#define CARD_NAME_MAX     16
#define CARD_UID_MAX      16
#define MAX_CARDS_EEPROM  32

/************* 舵机 *************/
#define SERVO_LOCK_ANGLE   180
#define SERVO_UNLOCK_ANGLE 0

/************* 防抖 *************/
#define TOGGLE_COOLDOWN   1000
#define BUTTON_DEBOUNCE   50

/************* NTP *************/
const char* ntpServer = "pool.ntp.org";
const long  timeZoneOffset = 8 * 3600;
#define NTP_SYNC_INTERVAL_MS  (6UL * 3600 * 1000)
#define NTP_RETRY_INTERVAL_MS (60UL * 1000)

/************* WiFi（改成你的） *************/
const char* ssid     = "your-wifi-ssid";
const char* password = "your-wifi-password";

/************* 管理员密码 *************/
const String ADMIN_PASSWORD = "your-web-admin-password";

/************* 特权卡（写死在此处，Web 端无法管理） *************/
// 特权卡特点：
//   1. 无论普通卡列表是什么状态，刷卡即授权
//   2. Web 界面不可见、不可增删改、导出不含、导入跳过
//   3. 日志用户名自动带 [特权用户] 前缀
// 格式：{ "卡号(大写16进制)", "显示姓名" }
struct PrivilegedCard {
    const char* uid;
    const char* name;
};

const PrivilegedCard PRIVILEGED_CARDS[] = {//特权卡列表，刷入后无法编辑
    { "A1B2C3D4", "admin" },
    // 在此继续添加更多特权卡，例如：
    // { "11223344", "admin1" },
    // { "AABBCCDD", "管理员2" },
};
const int PRIVILEGED_CARD_COUNT = sizeof(PRIVILEGED_CARDS) / sizeof(PRIVILEGED_CARDS[0]);

/************* 日志配置 *************/
#define RECENT_LOG_MAX       30
#define LOG_FILE_MAX_SIZE    (100UL * 1024 * 1024)
#define MAX_LOG_FILES        50
#define LOG_FILE_PREFIX      "/log_"
#define LOG_FILE_SUFFIX      ".csv"

/************* 安全/交互 *************/
#define NONCE_TTL_MS         300000UL
#define PENDING_CARD_TTL_MS  60000UL

/************* TCP 自动化控制 *************/
#define TCP_CMD_PORT      6666
#define TCP_CMD_SECRET    "your-tcp-connection-secret"
#define TCP_MAX_PLAIN     512
#define TCP_MAX_HEX       ((TCP_MAX_PLAIN / 16 + 2) * 16 * 2 + 128)
#define TCP_IDLE_TIMEOUT  3000UL          //3秒无数据/无完整消息则断开

/************* 全局对象 *************/
ESP8266WebServer server(80);
ESP8266HTTPUpdateServer httpUpdater;
WiFiUDP ntpUDP;
NTPClient timeClient(ntpUDP, ntpServer, timeZoneOffset);
MFRC522 mfrc522(RFID_SS_PIN, RFID_RST_PIN);
Servo doorServo;
WiFiServer tcpCmdServer(TCP_CMD_PORT);
WiFiClient tcpCmdClient;

/************* 日志结构 *************/
struct LogEntry {
    char time[24];
    char type[10];
    char source[10];
    char detail[128];
    char level[8];
};
LogEntry recentLogs[RECENT_LOG_MAX];
int recentLogHead  = 0;
int recentLogCount = 0;

/************* 全局变量 *************/
std::vector<String> authorizedCards;
String currentSession = "";

bool          isLocked = true;
unsigned long lastToggleTime = 0;

bool          lastButtonReading      = false;
bool          lastStableButtonState  = false;
unsigned long lastButtonDebounceTime = 0;

bool          sdAvailable   = false;
bool          rfidAvailable = false;
unsigned long lastRfidRetry = 0;
bool          ntpSynced     = false;
unsigned long lastNtpSyncTime = 0;
unsigned long lastNtpAttempt  = 0;
unsigned long lastRFIDreset = 0;

unsigned long lastActivityTime = 0;
bool          autoLockEnabled  = AUTO_LOCK_ENABLED_DEFAULT;
int           nightStartHour   = NIGHT_START_HOUR_DEFAULT;
int           nightStartMinute = NIGHT_START_MIN_DEFAULT;
int           nightEndHour     = NIGHT_END_HOUR_DEFAULT;
int           nightEndMinute   = NIGHT_END_MIN_DEFAULT;
int           idleTimeoutMin   = IDLE_TIMEOUT_MIN_DEFAULT;
int           a0Threshold      = A0_THRESHOLD_DEFAULT;
bool          a0TriggerBelow   = A0_TRIGGER_BELOW_DEFAULT;

int    currentLogFileNum  = 0;
String currentLogFileName = "";

// 安全
String adminPassHash = "";
String currentNonce  = "";
unsigned long nonceTime = 0;

// 快捷加卡
String pendingCardUID  = "";
unsigned long pendingCardTime = 0;

// TCP 接收
String        tcpRxBuf        = "";
unsigned long lastTcpRxTime   = 0;

/************* TCP 加解密静态缓冲区 *************/
static uint8_t _tcpDecRawBuf[640];
static uint8_t _tcpDecDataBuf[640];
static uint8_t _tcpEncDataBuf[640];
static uint8_t _tcpEncOutBuf[704];

/************* 函数声明 *************/
void addLog(String type, String source, String detail, String level = "info");
void formatBeijingTime(char* buf, size_t len);
String getBeijingTime();
void writeLogToSD(const LogEntry& e);
void initLogFile();
void createNewLogFile(int num);
void deleteOldestLogFile();
void toggleLockState(String source, String cardUID);
void loadAllSettings();
void saveAllSettings();
bool loadFromSD();
bool loadFromEEPROM();
bool saveToSD();
void saveToEEPROM();
bool isNightTime();
bool checkA0Condition();
void checkAutoLock();
bool rfidInit(bool log = true);
void connectWiFi();
void updateTime();
void beep(int times, int length = 100);
void errorAlert(int times);
void checkButton();
void checkRFID();
String getCardUID();
bool isCardAuthorized(String cardUID);
void setupWebServer();
bool checkAuth();
void getRecentLogsJSON(String& json);
String sha256Hex(const String& input);
String genNonce();

// 特权卡辅助
const char* findPrivilegedName(const String& cardUID);
String      getCardUserName(const String& cardUID);
bool        isPrivilegedCard(const String& cardUID);

String tcpEncrypt(const String& plaintext);
String tcpDecrypt(const String& hexInput);
String command_progress(String comm, String ip = "");
void   checkTcpCommand();

/************* 统一动作函数 *************/
void door_unlock(String source, bool canbeep = true, String extra = "") {
    if (!isLocked) {
        lastActivityTime = millis();
        return;
    }
    doorServo.write(SERVO_UNLOCK_ANGLE);
    isLocked = false;
    lastToggleTime   = millis();
    lastActivityTime = millis();
    if (canbeep) beep(2);
    String detail = "动作=UNLOCKED";
    if (extra.length() > 0) detail += " " + extra;
    addLog("LOCK", source, detail, "info");
    Serial.println("→ 开锁 (" + source + ")");
}

void door_lock(String source, bool canbeep = true, String extra = "") {
    if (isLocked) {
        lastActivityTime = millis();
        return;
    }
    doorServo.write(SERVO_LOCK_ANGLE);
    isLocked = true;
    lastToggleTime   = millis();
    lastActivityTime = millis();
    if (canbeep) beep(1, 400);
    String detail = "动作=LOCKED";
    if (extra.length() > 0) detail += " " + extra;
    addLog("LOCK", source, detail, "info");
    Serial.println("→ 上锁 (" + source + ")");
}

/************* 特权卡查找与用户显示名 *************/
const char* findPrivilegedName(const String& cardUID) {
    for (int i = 0; i < PRIVILEGED_CARD_COUNT; i++) {
        if (cardUID.equalsIgnoreCase(PRIVILEGED_CARDS[i].uid)) {
            return PRIVILEGED_CARDS[i].name;
        }
    }
    return nullptr;
}

bool isPrivilegedCard(const String& cardUID) {
    return findPrivilegedName(cardUID) != nullptr;
}

String getCardUserName(const String& cardUID) {
    // ① 特权卡优先，前缀 [特权用户]
    const char* p = findPrivilegedName(cardUID);
    if (p) {
        return String("[特权用户]") + p;
    }
    // ② 普通卡查询
    for (String entry : authorizedCards) {
        int c = entry.indexOf(',');
        if (entry.substring(c + 1).equalsIgnoreCase(cardUID)) {
            return entry.substring(0, c);
        }
    }
    return "";
}

/************* SHA-256 工具 *************/
String sha256Hex(const String& input) {
    br_sha256_context ctx;
    br_sha256_init(&ctx);
    br_sha256_update(&ctx, input.c_str(), input.length());
    unsigned char hash[32];
    br_sha256_out(&ctx, hash);
    String hex;
    hex.reserve(64);
    static const char HEX_CHARS[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        hex += HEX_CHARS[(hash[i] >> 4) & 0x0F];
        hex += HEX_CHARS[hash[i] & 0x0F];
    }
    return hex;
}

String genNonce() {
    String s = "";
    s.reserve(64);
    static const char HEX_CHARS[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        s += HEX_CHARS[random(16)];
        s += HEX_CHARS[random(16)];
    }
    return s;
}

/************* TCP 加解密 *************/
static String _tcpBytesToHex(const uint8_t* data, size_t len) {
    static const char HEX_CHARS[] = "0123456789abcdef";
    String s;
    s.reserve(len * 2);
    for (size_t i = 0; i < len; i++) {
        s += HEX_CHARS[(data[i] >> 4) & 0x0F];
        s += HEX_CHARS[data[i] & 0x0F];
    }
    return s;
}

static int _tcpHexVal(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool _tcpHexToBytes(const String& hex, uint8_t* out, size_t maxLen, size_t& outLen) {
    if (hex.length() == 0 || hex.length() % 2 != 0) return false;
    size_t n = hex.length() / 2;
    if (n > maxLen) return false;
    for (size_t i = 0; i < n; i++) {
        int hi = _tcpHexVal(hex.charAt(i * 2));
        int lo = _tcpHexVal(hex.charAt(i * 2 + 1));
        if (hi < 0 || lo < 0) return false;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    outLen = n;
    return true;
}

static size_t _tcpPkcs7Pad(uint8_t* buf, size_t len) {
    size_t pad = 16 - (len % 16);
    for (size_t i = 0; i < pad; i++) buf[len + i] = (uint8_t)pad;
    return len + pad;
}

static bool _tcpPkcs7Unpad(uint8_t* buf, size_t& len) {
    if (len == 0 || len % 16 != 0) return false;
    uint8_t pad = buf[len - 1];
    if (pad == 0 || pad > 16) return false;
    for (size_t i = len - pad; i < len; i++) {
        if (buf[i] != pad) return false;
    }
    len -= pad;
    return true;
}

static void _tcpDeriveKeys(uint8_t* aesKey16, uint8_t* hmacKey32) {
    br_sha256_context ctx;
    br_sha256_init(&ctx);
    br_sha256_update(&ctx, TCP_CMD_SECRET, strlen(TCP_CMD_SECRET));
    uint8_t h[32];
    br_sha256_out(&ctx, h);
    memcpy(aesKey16, h, 16);

    br_sha256_init(&ctx);
    br_sha256_update(&ctx, TCP_CMD_SECRET, strlen(TCP_CMD_SECRET));
    br_sha256_update(&ctx, "hmac", 4);
    br_sha256_out(&ctx, hmacKey32);
}

String tcpEncrypt(const String& plaintext) {
    size_t plainLen = plaintext.length();
    if (plainLen > TCP_MAX_PLAIN) return "";

    size_t bufLen = ((plainLen / 16) + 1) * 16;
    if (bufLen > sizeof(_tcpEncDataBuf)) return "";

    memcpy(_tcpEncDataBuf, plaintext.c_str(), plainLen);
    _tcpPkcs7Pad(_tcpEncDataBuf, plainLen);

    uint8_t aesKey[16], hmacKey[32];
    _tcpDeriveKeys(aesKey, hmacKey);

    size_t outLen = 16 + bufLen + 32;
    if (outLen > sizeof(_tcpEncOutBuf)) return "";
    for (int i = 0; i < 16; i++) {
        _tcpEncOutBuf[i] = (uint8_t)random(256);
    }
    uint8_t ivCopy[16];
    memcpy(ivCopy, _tcpEncOutBuf, 16);
    br_aes_ct_cbcenc_keys cc;
    br_aes_ct_cbcenc_init(&cc, aesKey, 16);
    br_aes_ct_cbcenc_run(&cc, ivCopy, _tcpEncDataBuf, bufLen);
    memcpy(_tcpEncOutBuf + 16, _tcpEncDataBuf, bufLen);
    br_hmac_key_context kc;
    br_hmac_key_init(&kc, &br_sha256_vtable, hmacKey, 32);
    br_hmac_context hc;
    br_hmac_init(&hc, &kc, 0);
    br_hmac_update(&hc, _tcpEncOutBuf, 16 + bufLen);
    br_hmac_out(&hc, _tcpEncOutBuf + 16 + bufLen);
    return _tcpBytesToHex(_tcpEncOutBuf, outLen);
}

String tcpDecrypt(const String& hexInput) {
    size_t rawLen = 0;
    if (!_tcpHexToBytes(hexInput, _tcpDecRawBuf, sizeof(_tcpDecRawBuf), rawLen)) return "";
    if (rawLen < 64 || (rawLen - 48) % 16 != 0) return "";

    uint8_t aesKey[16], hmacKey[32];
    _tcpDeriveKeys(aesKey, hmacKey);

    uint8_t expectMac[32];
    br_hmac_key_context kc;
    br_hmac_key_init(&kc, &br_sha256_vtable, hmacKey, 32);
    br_hmac_context hc;
    br_hmac_init(&hc, &kc, 0);
    br_hmac_update(&hc, _tcpDecRawBuf, rawLen - 32);
    br_hmac_out(&hc, expectMac);

    uint8_t diff = 0;
    for (int i = 0; i < 32; i++) diff |= (uint8_t)(expectMac[i] ^ _tcpDecRawBuf[rawLen - 32 + i]);
    if (diff != 0) return "";

    uint8_t iv[16];
    memcpy(iv, _tcpDecRawBuf, 16);
    size_t cipherLen = rawLen - 48;
    if (cipherLen > sizeof(_tcpDecDataBuf)) return "";
    memcpy(_tcpDecDataBuf, _tcpDecRawBuf + 16, cipherLen);

    br_aes_ct_cbcdec_keys cd;
    br_aes_ct_cbcdec_init(&cd, aesKey, 16);
    br_aes_ct_cbcdec_run(&cd, iv, _tcpDecDataBuf, cipherLen);

    size_t plainLen = cipherLen;
    if (!_tcpPkcs7Unpad(_tcpDecDataBuf, plainLen)) return "";

    String result;
    result.reserve(plainLen);
    for (size_t i = 0; i < plainLen; i++) result += (char)_tcpDecDataBuf[i];
    return result;
}

/************* HTML（PROGMEM） *************/
const char INDEX_HTML[] PROGMEM = R"=====(
<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>智能门锁系统</title>
<style>
:root{
  --bg-1:#6366f1; --bg-2:#8b5cf6; --bg-3:#a855f7;
  --shadow-sm:0 2px 8px rgba(15,23,42,.06);
  --shadow-md:0 8px 24px rgba(15,23,42,.08);
  --shadow-lg:0 20px 50px rgba(15,23,42,.25);
  --text-1:#1e293b; --text-2:#64748b; --text-3:#94a3b8;
  --line:#eef2f7;
  --ok:#10b981; --warn:#f59e0b; --err:#ef4444; --info:#3b82f6;
}
*{box-sizing:border-box;margin:0;padding:0}
body{
  font-family:-apple-system,BlinkMacSystemFont,'Segoe UI','PingFang SC','Microsoft YaHei',sans-serif;
  background:linear-gradient(135deg,var(--bg-1) 0%,var(--bg-2) 50%,var(--bg-3) 100%);
  background-attachment:fixed;min-height:100vh;padding:24px 20px 40px;color:var(--text-1);
  -webkit-font-smoothing:antialiased;line-height:1.5;
}
.container{max-width:940px;margin:0 auto}
.password-overlay{position:fixed;inset:0;z-index:1000;background:rgba(15,23,42,.55);
  backdrop-filter:blur(8px);display:flex;align-items:center;justify-content:center;padding:20px}
.password-box{background:rgba(255,255,255,.98);padding:32px 28px;border-radius:22px;
  width:360px;max-width:100%;box-shadow:var(--shadow-lg)}
.password-box .lock-ico{width:56px;height:56px;margin:0 auto 16px;border-radius:16px;
  background:linear-gradient(135deg,var(--bg-1),var(--bg-3));display:flex;align-items:center;
  justify-content:center;font-size:26px}
.password-box h2{margin-bottom:20px;text-align:center;font-size:19px;font-weight:700}
.password-box input{margin-bottom:12px;font-size:15px;padding:12px 14px;letter-spacing:2px;
  width:100%;border:1.5px solid var(--line);border-radius:10px;outline:none;transition:all .18s}
.password-box input:focus{border-color:var(--bg-1);box-shadow:0 0 0 3px rgba(99,102,241,.12)}
.password-box button{width:100%;padding:12px;font-size:15px;border:none;border-radius:10px;
  background:linear-gradient(135deg,var(--bg-1),var(--bg-2));color:#fff;font-weight:600;cursor:pointer}
#passwordError{min-height:18px;color:var(--err);margin-top:12px;text-align:center;font-size:13px}
.header{background:rgba(255,255,255,.92);backdrop-filter:blur(10px);padding:18px 24px;
  border-radius:18px;margin-bottom:18px;box-shadow:var(--shadow-md);
  display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px}
.header h1{font-size:20px;font-weight:700;display:flex;align-items:center;gap:10px}
.header .subtitle{font-size:12px;color:var(--text-3);margin-top:4px}
.online-dot{display:inline-flex;align-items:center;gap:8px;padding:6px 14px;border-radius:20px;
  background:#dcfce7;color:#15803d;font-size:12px;font-weight:600}
.online-dot.offline{background:#fee2e2;color:#b91c1c}
.online-dot .dot{width:8px;height:8px;border-radius:50%;background:currentColor;
  animation:pulse-dot 2s infinite}
@keyframes pulse-dot{0%,100%{opacity:1}50%{opacity:.3}}
.card{background:#fff;padding:22px 24px;border-radius:18px;margin-bottom:18px;
  box-shadow:var(--shadow-sm);border:1px solid rgba(226,232,240,.7)}
.card h2{font-size:15px;color:var(--text-1);margin-bottom:16px;font-weight:700;
  display:flex;align-items:center;gap:8px}
.card h2 .hint{font-size:11px;color:var(--text-3);font-weight:400;margin-left:auto}
button{padding:9px 16px;border:none;border-radius:10px;cursor:pointer;font-size:13px;
  font-weight:600;transition:all .18s;background:linear-gradient(135deg,var(--bg-1),var(--bg-2));
  color:#fff;margin:3px 6px 3px 0;font-family:inherit}
button:hover{transform:translateY(-1px);box-shadow:0 4px 12px rgba(99,102,241,.35)}
button:active{transform:translateY(1px)}
button:disabled{opacity:.55;cursor:not-allowed;transform:none;box-shadow:none}
.btn-lock{background:linear-gradient(135deg,#f87171,#dc2626)}
.btn-unlock{background:linear-gradient(135deg,#34d399,#059669)}
.btn-secondary{background:#f1f5f9;color:var(--text-2);border:1px solid var(--line)}
.btn-secondary:hover{background:#e2e8f0;box-shadow:none}
input[type=text],input[type=password],input[type=number],input[type=time],input[type=file],select{
  padding:10px 14px;border:1.5px solid var(--line);border-radius:10px;font-size:14px;
  outline:none;transition:all .18s;background:#fff;color:var(--text-1);font-family:inherit;width:100%}
input:focus,select:focus{border-color:var(--bg-1);box-shadow:0 0 0 3px rgba(99,102,241,.12)}
.lock-status{display:inline-flex;align-items:center;gap:12px;padding:12px 22px;
  border-radius:14px;font-size:18px;font-weight:700;margin-bottom:16px;border:1px solid transparent}
.lock-status.locked{background:linear-gradient(135deg,#fff1f2,#ffe4e6);color:#be123c;border-color:#fecdd3}
.lock-status.unlocked{background:linear-gradient(135deg,#ecfdf5,#d1fae5);color:#047857;border-color:#a7f3d0}
.lock-status .dot{width:10px;height:10px;border-radius:50%;background:currentColor}
.status-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:10px;margin-top:14px}
.status-item{padding:12px;background:#f8fafc;border-radius:12px;border:1px solid var(--line)}
.status-item .label{font-size:10px;color:var(--text-3);margin-bottom:5px;
  text-transform:uppercase;letter-spacing:.5px;font-weight:600}
.status-item .value{font-size:13px;font-weight:700;word-break:break-all;
  font-family:ui-monospace,Menlo,monospace}
.badge{display:inline-block;padding:3px 10px;border-radius:20px;font-size:11px;font-weight:700}
.badge-on{background:#dcfce7;color:#15803d}
.badge-off{background:#f1f5f9;color:#64748b}
.badge-warn{background:#fef3c7;color:#b45309}
.badge-err{background:#fee2e2;color:#b91c1c}
.setting-row{display:flex;align-items:center;gap:10px;margin:12px 0;flex-wrap:wrap}
.setting-row label{font-size:13px;color:var(--text-2);min-width:100px;font-weight:500}
.setting-row input[type=number],.setting-row input[type=time],.setting-row select{width:auto;min-width:110px}
.quick-add{background:linear-gradient(135deg,#fef3c7,#fed7aa);border:2px dashed #fb923c;
  padding:16px;border-radius:14px;margin-bottom:14px;display:none}
.quick-add.active{display:block;animation:popIn .3s ease}
.quick-add .tip{font-size:12px;color:#9a3412;margin-bottom:10px;font-weight:600}
.quick-add .row{display:grid;grid-template-columns:1fr 1fr auto;gap:10px;align-items:center}
.quick-add code{background:#fff;padding:8px 12px;border-radius:8px;font-family:ui-monospace,monospace;
  font-size:13px;font-weight:700;color:#9a3412}
@keyframes popIn{from{opacity:0;transform:scale(.97)}to{opacity:1;transform:scale(1)}}
.card-input-group{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-bottom:10px}
.action-row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.toggle-checkbox{display:inline-flex;align-items:center;gap:10px;cursor:pointer;font-size:13px;
  color:var(--text-1);font-weight:500;user-select:none}
.toggle-checkbox input{appearance:none;width:42px;height:24px;background:#cbd5e1;border-radius:20px;
  position:relative;cursor:pointer;transition:background .2s;flex:none}
.toggle-checkbox input::after{content:'';position:absolute;top:50%;left:2px;width:20px;height:20px;
  border-radius:50%;background:#fff;box-shadow:0 2px 5px rgba(0,0,0,.2);transition:transform .2s;
  transform:translateY(-50%)}
.toggle-checkbox input:checked{background:linear-gradient(135deg,var(--bg-1),var(--bg-2))}
.toggle-checkbox input:checked::after{transform:translate(20px,-50%)}
.table-wrap{border:1px solid var(--line);border-radius:12px;overflow:hidden;margin-top:12px}
table{width:100%;border-collapse:collapse}
th,td{padding:11px 12px;text-align:left;border-bottom:1px solid var(--line);font-size:13px}
th{font-size:11px;color:var(--text-3);font-weight:700;text-transform:uppercase;
  letter-spacing:.5px;background:#f8fafc}
tbody tr:last-child td{border-bottom:none}
tbody tr:hover td{background:#f8fafc}
td .btn-secondary{padding:4px 10px;font-size:11px;margin:0}
.log-list{max-height:400px;overflow-y:auto;margin-top:12px;padding-right:6px}
.log-list::-webkit-scrollbar{width:6px}
.log-list::-webkit-scrollbar-thumb{background:#cbd5e1;border-radius:10px}
.log-item{padding:9px 12px;margin-bottom:6px;border-left:3px solid #cbd5e0;background:#f8fafc;
  border-radius:8px;font-size:12px;display:flex;gap:8px;align-items:baseline;flex-wrap:wrap}
.log-item.success{border-left-color:var(--ok);background:#ecfdf5}
.log-item.warning{border-left-color:var(--warn);background:#fffbeb}
.log-item.error{border-left-color:var(--err);background:#fef2f2}
.log-item.info{border-left-color:var(--info)}
.log-time{color:var(--text-3);font-family:ui-monospace,monospace;font-size:10px;white-space:nowrap}
.log-type{padding:1px 7px;border-radius:4px;font-size:10px;font-weight:700;background:#e2e8f0;
  color:var(--text-2);white-space:nowrap}
.log-detail{flex:1;word-break:break-all}
.empty{text-align:center;color:var(--text-3);padding:28px;font-size:13px;background:#f8fafc;
  border-radius:10px;border:1px dashed var(--line)}
.privileged-hint{font-size:11px;color:#94a3b8;margin-top:6px}
@media (max-width:600px){
  body{padding:14px 12px 28px}
  .card{padding:18px 16px}
  .card-input-group,.quick-add .row{grid-template-columns:1fr}
  .status-grid{grid-template-columns:1fr 1fr}
}
</style>
</head>
<body>

<div id="passwordForm" class="password-overlay">
  <div class="password-box">
    <div class="lock-ico">🔐</div>
    <h2>管理员验证</h2>
    <input type="password" id="adminPassword" placeholder="请输入管理员密码">
    <button onclick="verifyPassword()" id="loginBtn">验证</button>
    <div id="passwordError"></div>
  </div>
</div>

<div id="adminPanel" class="container" style="display:none">
  <div class="header">
    <div>
      <h1>🔒 智能门锁管理系统</h1>
      <div class="subtitle">为宿舍提供一些基于自动化的安全保障</div>
    </div>
    <div id="onlineStatus" class="online-dot">
      <span class="dot"></span><span id="onlineText">在线</span>
    </div>
  </div>

  <div class="card">
    <h2>门锁状态</h2>
    <div id="lockStatus" class="lock-status locked"><span class="dot"></span><span id="lockText">上锁</span></div>
    <div>
      <button class="btn-unlock" onclick="setLock(false)">🔓 开锁</button>
      <button class="btn-lock" onclick="setLock(true)">🔒 上锁</button>
    </div>
    <div class="status-grid">
      <div class="status-item"><div class="label">📡 IP</div><div class="value" id="ipAddr">--</div></div>
      <div class="status-item"><div class="label">🕐 时间</div><div class="value" id="currentTime">--</div></div>
      <div class="status-item"><div class="label">⏱ NTP</div><div class="value"><span id="ntpBadge" class="badge badge-off">--</span></div></div>
      <div class="status-item"><div class="label">🌙 夜间</div><div class="value"><span id="nightBadge" class="badge badge-off">--</span></div></div>
      <div class="status-item"><div class="label">💾 存储</div><div class="value"><span id="storageBadge" class="badge badge-off">--</span></div></div>
      <div class="status-item"><div class="label">📶 RFID</div><div class="value"><span id="rfidBadge" class="badge badge-off">--</span></div></div>
      <div class="status-item"><div class="label">🔌 A0</div><div class="value" id="a0Value">--</div></div>
    </div>
  </div>

  <div class="card">
    <h2>🌙 夜间自动落锁</h2>
    <div class="setting-row">
      <label class="toggle-checkbox"><input type="checkbox" id="autoLockEnabled"> 启用自动落锁</label>
    </div>
    <div class="setting-row">
      <label>夜间开始</label><input type="time" id="nightStart">
      <label>夜间结束</label><input type="time" id="nightEnd">
    </div>
    <div class="setting-row">
      <label>无操作超时(分)</label>
      <input type="number" id="idleTimeoutMin" min="1" max="1440" style="width:110px">
    </div>
    <div class="setting-row">
      <label>A0 阈值</label>
      <input type="number" id="a0Threshold" min="0" max="1023" style="width:110px">
      <select id="a0TriggerBelow" style="width:auto;min-width:130px">
        <option value="true">低于阈值触发</option>
        <option value="false">高于阈值触发</option>
      </select>
    </div>
    <button onclick="saveConfig()">💾 保存设置</button>
    <span id="configMsg" style="font-size:12px;font-weight:600"></span>
  </div>

  <div class="card">
    <h2>🎫 授权卡管理</h2>

    <div id="quickAddBox" class="quick-add">
      <div class="tip">✨ 检测到新卡 <code id="quickCardUID">--</code>，填写姓名即可快速添加</div>
      <div class="row">
        <input type="text" id="quickName" placeholder="姓名">
        <span style="font-size:12px;color:#9a3412">60 秒内有效</span>
        <button onclick="quickAddCard()">快速添加</button>
      </div>
    </div>

    <div class="card-input-group">
      <input type="text" id="userName" placeholder="姓名（手动输入）">
      <input type="text" id="newCard" placeholder="卡号（手动输入）">
    </div>
    <div class="action-row">
      <button onclick="addCard()">➕ 添加卡</button>
      <button class="btn-secondary" onclick="exportCards()">⬇ 导出 CSV</button>
      <label class="btn-secondary" style="display:inline-block;padding:9px 16px;border-radius:10px;
             cursor:pointer;font-size:13px;font-weight:600;border:1px solid var(--line);margin:3px 6px 3px 0">
        ⬆ 导入 CSV
        <input type="file" id="importFile" accept=".csv,.txt" style="display:none" onchange="importCards()">
      </label>
    </div>
    <div class="privileged-hint">💡 特权卡在本页不可见、不可管理，仅在日志中以 <b>[特权用户]</b> 显示</div>
    <div class="table-wrap">
      <table id="cardsTable">
        <thead><tr><th>姓名</th><th>卡号</th><th style="width:80px">操作</th></tr></thead>
        <tbody></tbody>
      </table>
    </div>
  </div>

  <div class="card">
    <h2>📋 最近事件日志 <span class="hint">内存记录 · 最新 30 条</span></h2>
    <div id="logList" class="log-list"><div class="empty">暂无日志</div></div>
  </div>
</div>

<script>
function sha256Hex(ascii){
  function rightRotate(v,a){return (v>>>a)|(v<<(32-a))}
  var mathPow=Math.pow,maxWord=mathPow(2,32),result='',words=[],asciiBitLength=ascii.length*8;
  var hash=sha256Hex.h=sha256Hex.h||[];
  var k=sha256Hex.k=sha256Hex.k||[];
  var primeCounter=k.length,isComposite={};
  for(var candidate=2;primeCounter<64;candidate++){
    if(!isComposite[candidate]){
      for(var i=0;i<313;i+=candidate)isComposite[i]=candidate;
      hash[primeCounter]=(mathPow(candidate,.5)*maxWord)|0;
      k[primeCounter++]=(mathPow(candidate,1/3)*maxWord)|0;
    }
  }
  ascii+='\x80';
  while(ascii.length%64-56)ascii+='\x00';
  for(var i=0;i<ascii.length;i++){
    var j=ascii.charCodeAt(i);if(j>>8)return;
    words[i>>2]|=j<<((3-i)%4)*8;
  }
  words[words.length]=((asciiBitLength/maxWord)|0);
  words[words.length]=asciiBitLength;
  for(var j=0;j<words.length;){
    var w=words.slice(j,j+=16),oldHash=hash;hash=hash.slice(0,8);
    for(var i=0;i<64;i++){
      var w15=w[i-15],w2=w[i-2],a=hash[0],e=hash[4];
      var temp1=hash[7]
        +(rightRotate(e,6)^rightRotate(e,11)^rightRotate(e,25))
        +((e&hash[5])^((~e)&hash[6]))+k[i]
        +(w[i]=(i<16)?w[i]:(
          w[i-16]
          +(rightRotate(w15,7)^rightRotate(w15,18)^(w15>>>3))
          +w[i-7]
          +(rightRotate(w2,17)^rightRotate(w2,19)^(w2>>>10))
        )|0);
      var temp2=(rightRotate(a,2)^rightRotate(a,13)^rightRotate(a,22))
        +((a&hash[1])^(a&hash[2])^(hash[1]&hash[2]));
      hash=[(temp1+temp2)|0].concat(hash);
      hash[4]=(hash[4]+temp1)|0;
    }
    for(var i=0;i<8;i++)hash[i]=(hash[i]+oldHash[i])|0;
  }
  for(var i=0;i<8;i++){
    for(var j=3;j+1;j--){
      var b=(hash[i]>>(j*8))&255;
      result+=((b<16)?0:'')+b.toString(16);
    }
  }
  return result;
}

let sessionToken = "";
let statusInterval = null;
let pendingPollInterval = null;
let failCount = 0;
let lastLogsHtml = "";
let lastCardsSignature = "";
let lastPendingCard = "";

document.addEventListener('DOMContentLoaded', () => {
  const t = localStorage.getItem('sessionToken');
  if (t) { sessionToken = t; verifyToken(t); }
  document.getElementById('adminPassword').addEventListener('keydown', e => {
    if (e.key === 'Enter') { e.preventDefault(); verifyPassword(); }
  });
});

function verifyToken(token) {
  fetch('/api/status', { headers: { 'Authorization': 'Bearer ' + token } })
    .then(r => { if (r.ok) showAdminPanel(); else localStorage.removeItem('sessionToken'); })
    .catch(() => {});
}

function showAdminPanel() {
  document.getElementById('passwordForm').style.display = 'none';
  document.getElementById('adminPanel').style.display = 'block';
  loadCards(); loadConfig();
  if (!statusInterval) statusInterval = setInterval(updateStatus, 1500);
  if (!pendingPollInterval) pendingPollInterval = setInterval(pollPendingCard, 1500);
  updateStatus(); pollPendingCard();
}

async function verifyPassword() {
  const password = document.getElementById('adminPassword').value;
  if (!password) { document.getElementById('passwordError').textContent = '请输入密码'; return; }
  const errEl = document.getElementById('passwordError');
  const btn = document.getElementById('loginBtn');
  errEl.textContent = '验证中...';
  btn.disabled = true;
  try {
    const chal = await fetch('/api/challenge').then(r => r.json());
    const passHash = sha256Hex(password);
    const response = sha256Hex(passHash + chal.nonce);
    const res = await fetch('/api/verify', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ nonce: chal.nonce, response })
    });
    const d = await res.json();
    if (d.success) {
      sessionToken = d.token;
      localStorage.setItem('sessionToken', sessionToken);
      errEl.textContent = '';
      showAdminPanel();
    } else errEl.textContent = d.message || '密码错误';
  } catch (e) {
    errEl.textContent = '网络错误：' + e.message;
  } finally {
    btn.disabled = false;
  }
}

function updateStatus() {
  fetch('/api/status', { headers: { 'Authorization': 'Bearer ' + sessionToken } })
    .then(r => {
      if (r.status === 401) { localStorage.removeItem('sessionToken'); location.reload(); return; }
      return r.json();
    })
    .then(d => {
      if (!d) return;
      failCount = 0;
      setOnlineStatus(true);
      document.getElementById('ipAddr').textContent = d.ip || '--';
      document.getElementById('currentTime').textContent = d.time || '--';
      document.getElementById('a0Value').textContent = d.a0Value !== undefined ? d.a0Value : '--';
      const ls = document.getElementById('lockStatus');
      const lt = document.getElementById('lockText');
      if (d.locked) { ls.className='lock-status locked'; lt.textContent='上锁'; }
      else { ls.className='lock-status unlocked'; lt.textContent='不锁门'; }
      const nb = document.getElementById('ntpBadge');
      nb.textContent = d.ntpSynced ? '已校准' : '未校准';
      nb.className = 'badge ' + (d.ntpSynced ? 'badge-on' : 'badge-warn');
      const night = document.getElementById('nightBadge');
      night.textContent = d.inNightWindow ? '是' : '否';
      night.className = 'badge ' + (d.inNightWindow ? 'badge-on' : 'badge-off');
      const sb = document.getElementById('storageBadge');
      sb.textContent = d.sdAvailable ? 'SD 卡' : 'EEPROM';
      sb.className = 'badge ' + (d.sdAvailable ? 'badge-on' : 'badge-warn');
      const rb = document.getElementById('rfidBadge');
      rb.textContent = d.rfidAvailable ? '在线' : '离线';
      rb.className = 'badge ' + (d.rfidAvailable ? 'badge-on' : 'badge-err');
      renderLogs(d.recentLogs || []);
    })
    .catch(() => {
      failCount++;
      if (failCount >= 3) setOnlineStatus(false);
    });
}

function setOnlineStatus(online) {
  const el = document.getElementById('onlineStatus');
  const txt = document.getElementById('onlineText');
  if (online) { el.classList.remove('offline'); txt.textContent = '在线'; }
  else { el.classList.add('offline'); txt.textContent = '离线'; }
}

function renderLogs(logs) {
  const c = document.getElementById('logList');
  if (!logs || logs.length === 0) {
    if (lastLogsHtml === '<div class="empty">暂无日志</div>') return;
    lastLogsHtml = '<div class="empty">暂无日志</div>';
    c.innerHTML = lastLogsHtml;
    return;
  }
  let html = '';
  for (let i = logs.length - 1; i >= 0; i--) {
    const l = logs[i];
    html += '<div class="log-item ' + (l.level||'info') + '">' +
            '<span class="log-time">' + escapeHtml(l.time||'') + '</span>' +
            '<span class="log-type">' + escapeHtml(l.type||'') + '</span>' +
            '<span class="log-detail">' + escapeHtml(l.detail||'') + '</span></div>';
  }
  if (html === lastLogsHtml) return;
  lastLogsHtml = html;
  c.innerHTML = html;
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, m => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m]));
}

function pollPendingCard() {
  fetch('/api/pendingCard', { headers: { 'Authorization': 'Bearer ' + sessionToken } })
    .then(r => r.json())
    .then(d => {
      const box = document.getElementById('quickAddBox');
      const uidEl = document.getElementById('quickCardUID');
      if (d.card && d.card.length > 0) {
        if (d.card !== lastPendingCard) {
          lastPendingCard = d.card;
          uidEl.textContent = d.card;
          box.classList.add('active');
          document.getElementById('quickName').focus();
        }
      } else {
        lastPendingCard = "";
        box.classList.remove('active');
      }
    })
    .catch(() => {});
}

function quickAddCard() {
  const name = document.getElementById('quickName').value.trim();
  if (!name) { alert('请输入姓名'); return; }
  if (!lastPendingCard) { alert('请先刷未授权卡'); return; }
  fetch('/api/cards', {
    method: 'POST',
    headers: {'Content-Type':'application/json','Authorization':'Bearer '+sessionToken},
    body: JSON.stringify({ userName: name, card: lastPendingCard })
  }).then(r => {
    if (r.ok) {
      document.getElementById('quickName').value = '';
      document.getElementById('quickAddBox').classList.remove('active');
      lastPendingCard = "";
      loadCards();
    } else r.json().then(d => alert(d.error || '添加失败'));
  });
}

function pad2(n){return (n<10?'0':'')+n}

function loadConfig() {
  fetch('/api/config', { headers: { 'Authorization': 'Bearer ' + sessionToken } })
    .then(r => r.json()).then(c => {
      document.getElementById('autoLockEnabled').checked = !!c.autoLockEnabled;
      document.getElementById('nightStart').value = pad2(c.nightStartHour)+':'+pad2(c.nightStartMinute);
      document.getElementById('nightEnd').value = pad2(c.nightEndHour)+':'+pad2(c.nightEndMinute);
      document.getElementById('idleTimeoutMin').value = c.idleTimeoutMin;
      document.getElementById('a0Threshold').value = c.a0Threshold;
      document.getElementById('a0TriggerBelow').value = c.a0TriggerBelow ? 'true' : 'false';
    });
}

function saveConfig() {
  const ns = document.getElementById('nightStart').value.split(':');
  const ne = document.getElementById('nightEnd').value.split(':');
  const data = {
    autoLockEnabled : document.getElementById('autoLockEnabled').checked,
    nightStartHour  : parseInt(ns[0]||0), nightStartMinute: parseInt(ns[1]||0),
    nightEndHour    : parseInt(ne[0]||0), nightEndMinute:   parseInt(ne[1]||0),
    idleTimeoutMin  : parseInt(document.getElementById('idleTimeoutMin').value),
    a0Threshold     : parseInt(document.getElementById('a0Threshold').value),
    a0TriggerBelow  : document.getElementById('a0TriggerBelow').value === 'true'
  };
  fetch('/api/config', {
    method:'POST',
    headers:{'Content-Type':'application/json','Authorization':'Bearer '+sessionToken},
    body: JSON.stringify(data)
  }).then(r => r.json()).then(d => {
    const m = document.getElementById('configMsg');
    m.textContent = d.success ? '✓ 已保存' : '✗ 保存失败';
    m.style.color = d.success ? '#10b981' : '#ef4444';
    setTimeout(()=>m.textContent='',3000);
    if (d.success) loadConfig();
  });
}

function setLock(locked) {
  fetch('/api/lock', {
    method:'POST',
    headers:{'Content-Type':'application/json','Authorization':'Bearer '+sessionToken},
    body: JSON.stringify({locked})
  }).then(r => r.json()).then(d => {
    if (d.success) updateStatus();
    else alert(d.error || '操作失败');
  });
}

function loadCards() {
  fetch('/api/cards', { headers: { 'Authorization': 'Bearer ' + sessionToken } })
    .then(r => r.json()).then(cards => {
      const tbody = document.querySelector('#cardsTable tbody');
      const sig = cards.map(c => c.card + '|' + c.userName).join(',');
      if (sig === lastCardsSignature) return;
      lastCardsSignature = sig;
      tbody.innerHTML = '';
      cards.forEach(card => {
        const row = tbody.insertRow();
        row.setAttribute('data-card', card.card);
        row.insertCell(0).textContent = card.userName;
        row.insertCell(1).textContent = card.card;
        const cell = row.insertCell(2);
        const btn = document.createElement('button');
        btn.textContent = '删除';
        btn.className = 'btn-secondary';
        btn.onclick = () => deleteCard(card.card);
        cell.appendChild(btn);
      });
    });
}

function addCard() {
  const userName = document.getElementById('userName').value.trim();
  const card = document.getElementById('newCard').value.trim();
  if (!userName || !card) { alert('请输入姓名和卡号'); return; }
  fetch('/api/cards', {
    method:'POST',
    headers:{'Content-Type':'application/json','Authorization':'Bearer '+sessionToken},
    body: JSON.stringify({userName, card})
  }).then(r => {
    if (r.ok) {
      document.getElementById('userName').value = '';
      document.getElementById('newCard').value = '';
      lastCardsSignature = "";
      loadCards();
    } else r.json().then(d => alert(d.error || '添加失败'));
  });
}

function deleteCard(card) {
  if (!confirm('确定删除卡 ' + card + ' 吗?')) return;
  fetch('/api/cards', {
    method:'DELETE',
    headers:{'Content-Type':'application/json','Authorization':'Bearer '+sessionToken},
    body: JSON.stringify({card})
  }).then(r => {
    if (!r.ok) r.json().then(d => alert(d.error || '删除失败'));
    else { lastCardsSignature = ""; loadCards(); }
  });
}

function exportCards() {
  fetch('/api/cards/export', { headers: { 'Authorization': 'Bearer ' + sessionToken } })
    .then(r => r.blob()).then(blob => {
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'cards_' + new Date().toISOString().slice(0,10) + '.csv';
      document.body.appendChild(a); a.click(); document.body.removeChild(a);
      URL.revokeObjectURL(url);
    });
}

function importCards() {
  const fileInput = document.getElementById('importFile');
  const file = fileInput.files[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = e => {
    fetch('/api/cards/import', {
      method:'POST',
      headers:{'Content-Type':'text/plain','Authorization':'Bearer '+sessionToken},
      body: e.target.result
    }).then(r => r.json()).then(d => {
      if (d.success) {
        alert('导入完成：新增 ' + d.added + ' 张，跳过（已存在）' + d.skipped + ' 张'
              + (d.privileged ? '，拒绝（与特权卡冲突）' + d.privileged + ' 张' : ''));
        lastCardsSignature = "";
        loadCards();
      } else alert(d.error || '导入失败');
    });
  };
  reader.readAsText(file);
  fileInput.value = '';
}
</script>
</body>
</html>
)=====";

/************* setup *************/
void setup() {
    Serial.begin(115200);
    delay(1000);
    Serial.println("\n系统启动中...");

    pinMode(BUTTON_PIN, INPUT_PULLDOWN_16);
    pinMode(BUZZER_PIN, OUTPUT);
    digitalWrite(BUZZER_PIN, LOW);

    doorServo.attach(SERVO_PIN);
    doorServo.write(SERVO_LOCK_ANGLE);
    isLocked = true;

    adminPassHash = sha256Hex(ADMIN_PASSWORD);
    Serial.println("管理员密码哈希: " + adminPassHash.substring(0, 16) + "...");

    // 打印特权卡清单
    Serial.printf("特权卡: %d 张\n", PRIVILEGED_CARD_COUNT);
    for (int i = 0; i < PRIVILEGED_CARD_COUNT; i++) {
        Serial.printf("  [%d] UID=%s  Name=%s\n",
                      i + 1, PRIVILEGED_CARDS[i].uid, PRIVILEGED_CARDS[i].name);
    }

    randomSeed(micros());

    SPI.begin();
    rfidInit();

    Serial.print("SD 卡初始化...");
    if (SD.begin(SD_CS_PIN)) {
        sdAvailable = true;
        Serial.println("成功");
        initLogFile();
    } else {
        sdAvailable = false;
        Serial.println("失败 → 降级 EEPROM + 仅内存日志");
    }

    loadAllSettings();
    connectWiFi();

    timeClient.begin();
    if (WiFi.status() == WL_CONNECTED) updateTime();
    lastNtpAttempt = millis();
    if (ntpSynced) lastNtpSyncTime = millis();

    setupWebServer();

    tcpCmdServer.begin();
    tcpCmdServer.setNoDelay(true);
    Serial.println("TCP 命令服务器已启动: 端口 " + String(TCP_CMD_PORT) + " (3s 空闲断开)");

    lastActivityTime = millis();

    addLog("BOOT", "SYSTEM", "系统启动完成", "info");
    if (sdAvailable) addLog("BOOT", "SYSTEM", "SD 卡日志已初始化", "info");
    else addLog("BOOT", "SYSTEM", "SD 卡不可用，仅内存日志", "warning");

    Serial.println("\n系统启动完成");
    if (WiFi.status() == WL_CONNECTED) Serial.println("IP: " + WiFi.localIP().toString());
    else Serial.println("WiFi 未连接（按键/RFID 仍可用）");
    Serial.println(sdAvailable ? "存储: SD 卡 + EEPROM" : "存储: 仅 EEPROM");
    Serial.println(rfidAvailable ? "RFID: 在线" : "RFID: 离线（自动重试）");
}

/************* loop *************/
void loop() {
    if (WiFi.status() == WL_CONNECTED) {
        server.handleClient();
        checkTcpCommand();
        if (!ntpSynced) {
            if (millis() - lastNtpAttempt >= NTP_RETRY_INTERVAL_MS) {
                lastNtpAttempt = millis();
                updateTime();
            }
        } else {
            if (millis() - lastNtpSyncTime >= NTP_SYNC_INTERVAL_MS) {
                updateTime();
            }
        }
    }

    checkButton();
    checkRFID();
    checkAutoLock();

    static unsigned long lastWifiRetry = 0;
    if (WiFi.status() != WL_CONNECTED && millis() - lastWifiRetry > 30000) {
        lastWifiRetry = millis();
        WiFi.reconnect();
    }
}

/************* 日志 *************/
void formatBeijingTime(char* buf, size_t len) {
    time_t t = now();
    if (t < 1600000000) { snprintf(buf, len, "--:--:--"); return; }
    struct tm *ti = localtime(&t);
    if (!ti) { snprintf(buf, len, "--:--:--"); return; }
    snprintf(buf, len, "%04d-%02d-%02d %02d:%02d:%02d",
             ti->tm_year + 1900, ti->tm_mon + 1, ti->tm_mday,
             ti->tm_hour, ti->tm_min, ti->tm_sec);
}

String getBeijingTime() {
    char buf[24];
    formatBeijingTime(buf, sizeof(buf));
    return String(buf);
}

void addLog(String type, String source, String detail, String level) {
    LogEntry& e = recentLogs[recentLogHead];
    formatBeijingTime(e.time, sizeof(e.time));
    snprintf(e.type, sizeof(e.type), "%s", type.c_str());
    snprintf(e.source, sizeof(e.source), "%s", source.c_str());
    snprintf(e.detail, sizeof(e.detail), "%s", detail.c_str());
    snprintf(e.level, sizeof(e.level), "%s", level.c_str());

    recentLogHead = (recentLogHead + 1) % RECENT_LOG_MAX;
    if (recentLogCount < RECENT_LOG_MAX) recentLogCount++;

    Serial.print("[LOG] ");
    Serial.print(e.time); Serial.print(" | ");
    Serial.print(e.type); Serial.print(" | ");
    Serial.print(e.source); Serial.print(" | ");
    Serial.println(e.detail);

    if (sdAvailable) writeLogToSD(e);
}

void getRecentLogsJSON(String& json) {
    json = "[";
    int start = (recentLogCount < RECENT_LOG_MAX) ? 0 : recentLogHead;
    for (int i = 0; i < recentLogCount; i++) {
        int idx = (start + i) % RECENT_LOG_MAX;
        if (i > 0) json += ",";
        json += "{\"time\":\"";  json += recentLogs[idx].time;
        json += "\",\"type\":\""; json += recentLogs[idx].type;
        json += "\",\"source\":\""; json += recentLogs[idx].source;
        json += "\",\"detail\":\""; json += recentLogs[idx].detail;
        json += "\",\"level\":\"";  json += recentLogs[idx].level;
        json += "\"}";
    }
    json += "]";
}

/************* SD 日志 *************/
void initLogFile() {
    if (!sdAvailable) return;
    int maxNum = 0;
    String maxName = "";
    File root = SD.open("/");
    if (!root) return;
    while (true) {
        File entry = root.openNextFile();
        if (!entry) break;
        String n = entry.name();
        if (!n.startsWith("/")) n = "/" + n;
        if (n.startsWith(LOG_FILE_PREFIX) && n.endsWith(LOG_FILE_SUFFIX)) {
            int s = n.indexOf(LOG_FILE_PREFIX) + strlen(LOG_FILE_PREFIX);
            int e = n.indexOf('.', s);
            if (e > s) {
                int num = n.substring(s, e).toInt();
                if (num > maxNum) { maxNum = num; maxName = n; }
            }
        }
        entry.close();
    }
    root.close();
    if (maxNum > 0) {
        currentLogFileNum = maxNum;
        currentLogFileName = maxName;
        File f = SD.open(currentLogFileName, "r");
        if (f) { size_t sz = f.size(); f.close(); if (sz >= LOG_FILE_MAX_SIZE) createNewLogFile(maxNum + 1); }
    } else {
        createNewLogFile(1);
    }
}

void createNewLogFile(int num) {
    currentLogFileNum = num;
    currentLogFileName = String(LOG_FILE_PREFIX) + num + LOG_FILE_SUFFIX;
    File f = SD.open(currentLogFileName, FILE_WRITE);
    if (f) { f.println("timestamp,type,source,detail"); f.close(); }
    int count = 0;
    File root = SD.open("/");
    if (root) {
        while (true) {
            File entry = root.openNextFile();
            if (!entry) break;
            String n = entry.name();
            if (!n.startsWith("/")) n = "/" + n;
            if (n.startsWith(LOG_FILE_PREFIX) && n.endsWith(LOG_FILE_SUFFIX)) count++;
            entry.close();
        }
        root.close();
    }
    while (count > MAX_LOG_FILES) { deleteOldestLogFile(); count--; }
}

void deleteOldestLogFile() {
    int minNum = 99999;
    String minName = "";
    File root = SD.open("/");
    if (!root) return;
    while (true) {
        File entry = root.openNextFile();
        if (!entry) break;
        String n = entry.name();
        if (!n.startsWith("/")) n = "/" + n;
        if (n.startsWith(LOG_FILE_PREFIX) && n.endsWith(LOG_FILE_SUFFIX)) {
            int s = n.indexOf(LOG_FILE_PREFIX) + strlen(LOG_FILE_PREFIX);
            int e = n.indexOf('.', s);
            if (e > s) {
                int num = n.substring(s, e).toInt();
                if (num < minNum) { minNum = num; minName = n; }
            }
        }
        entry.close();
    }
    root.close();
    if (minName.length() > 0 && SD.remove(minName)) Serial.println("删除旧日志: " + minName);
}

void writeLogToSD(const LogEntry& e) {
    if (!sdAvailable || currentLogFileName.length() == 0) return;
    File f = SD.open(currentLogFileName, "r");
    if (f) { size_t sz = f.size(); f.close(); if (sz >= LOG_FILE_MAX_SIZE) createNewLogFile(currentLogFileNum + 1); }
    f = SD.open(currentLogFileName, "a");
    if (!f) {
        deleteOldestLogFile();
        f = SD.open(currentLogFileName, "a");
        if (!f) { Serial.println("SD 日志写入失败"); return; }
    }
    f.print(e.time); f.print(","); f.print(e.type); f.print(",");
    f.print(e.source); f.print(","); f.println(e.detail);
    f.close();
}

/************* 按键 *************/
void checkButton() {
    bool reading = digitalRead(BUTTON_PIN);
    if (reading != lastButtonReading) lastButtonDebounceTime = millis();
    if ((millis() - lastButtonDebounceTime) > BUTTON_DEBOUNCE) {
        if (reading != lastStableButtonState) {
            lastStableButtonState = reading;
            if (reading == HIGH) { Serial.println("按键按下"); toggleLockState("BUTTON", ""); }
        }
    }
    lastButtonReading = reading;
}

void toggleLockState(String source, String cardUID) {
    if (millis() - lastToggleTime < TOGGLE_COOLDOWN) return;
    if (isLocked) door_unlock(source);
    else          door_lock(source);
}

/************* RFID *************/
bool rfidInit(bool log) {
    mfrc522.PCD_Init();
    delay(50);
    byte version = mfrc522.PCD_ReadRegister(mfrc522.VersionReg);
    if (version == 0x00 || version == 0xFF) {
        rfidAvailable = false;
        lastRFIDreset = millis();
        return false;
    }
    rfidAvailable = true;
    if (log) Serial.print("RFID 初始化成功，固件: 0x");
    if (log) Serial.println(version, HEX);
    lastRFIDreset = millis();
    return true;
}

void checkRFID() {
    if (!rfidAvailable) {
        if (millis() - lastRfidRetry >= 10000) { lastRfidRetry = millis(); rfidInit(); }
        return;
    }
    if (millis() - lastRFIDreset > 600000) { rfidInit(false); return; }  // 每10分钟自动重置
    byte version = mfrc522.PCD_ReadRegister(mfrc522.VersionReg);
    if (version == 0x00 || version == 0xFF) {
        rfidAvailable = false; lastRfidRetry = millis(); return;
    }
    if (!mfrc522.PICC_IsNewCardPresent() || !mfrc522.PICC_ReadCardSerial()) return;

    String cardUID = getCardUID();
    bool authorized = isCardAuthorized(cardUID);

    if (authorized) {
        pendingCardUID = "";    // 授权卡（含特权卡）清除待添加
        // 统一走 getCardUserName：特权卡返回 [特权用户]XXX，普通卡返回姓名
        String name = getCardUserName(cardUID);
        String tag = isPrivilegedCard(cardUID) ? " [PRIV]" : "";
        addLog("ACCESS", "RFID",
               "卡号=" + cardUID + " 用户=" + name + " 结果=GRANTED" + tag, "success");
        toggleLockState("RFID", cardUID);
    } else {
        beep(3);
        addLog("ACCESS", "RFID", "卡号=" + cardUID + " 结果=DENIED", "warning");
        pendingCardUID  = cardUID;
        pendingCardTime = millis();
    }
    mfrc522.PICC_HaltA();
    mfrc522.PCD_StopCrypto1();
}

String getCardUID() {
    String uid;
    for (byte i = 0; i < mfrc522.uid.size; i++) {
        uid += String(mfrc522.uid.uidByte[i] < 0x10 ? "0" : "");
        uid += String(mfrc522.uid.uidByte[i], HEX);
    }
    uid.toUpperCase();
    return uid;
}

bool isCardAuthorized(String cardUID) {
    // 特权卡无条件放行
    if (isPrivilegedCard(cardUID)) return true;
    // 普通卡
    for (String entry : authorizedCards) {
        int c = entry.indexOf(',');
        if (entry.substring(c + 1).equalsIgnoreCase(cardUID)) return true;
    }
    return false;
}

/************* 夜间自动落锁 *************/
bool isNightTime() {
    if (!ntpSynced) return false;
    int curMin = hour() * 60 + minute();
    int startMin = nightStartHour * 60 + nightStartMinute;
    int endMin = nightEndHour * 60 + nightEndMinute;
    if (startMin == endMin) return false;
    if (startMin < endMin) return curMin >= startMin && curMin < endMin;
    return curMin >= startMin || curMin < endMin;
}

bool checkA0Condition() {
    int val = analogRead(A0_PIN);
    return a0TriggerBelow ? (val < a0Threshold) : (val > a0Threshold);
}

void checkAutoLock() {
    static unsigned long lastCheck = 0;
    if (millis() - lastCheck < 1000) return;
    lastCheck = millis();
    if (!autoLockEnabled || !ntpSynced || isLocked || !isNightTime() || !checkA0Condition()) return;
    unsigned long idleMs = (unsigned long)idleTimeoutMin * 60000UL;
    if (millis() - lastActivityTime < idleMs) return;
    int a0 = analogRead(A0_PIN);
    door_lock("AUTO", false, "A0=" + String(a0) + " 夜间静默");
}

/************* 存储 *************/
void loadAllSettings() {
    autoLockEnabled  = AUTO_LOCK_ENABLED_DEFAULT;
    nightStartHour   = NIGHT_START_HOUR_DEFAULT;
    nightStartMinute = NIGHT_START_MIN_DEFAULT;
    nightEndHour     = NIGHT_END_HOUR_DEFAULT;
    nightEndMinute   = NIGHT_END_MIN_DEFAULT;
    idleTimeoutMin   = IDLE_TIMEOUT_MIN_DEFAULT;
    a0Threshold      = A0_THRESHOLD_DEFAULT;
    a0TriggerBelow   = A0_TRIGGER_BELOW_DEFAULT;
    authorizedCards.clear();

    bool loaded = false;
    if (sdAvailable) { loaded = loadFromSD(); if (loaded) Serial.println("从 SD 加载配置"); }
    if (!loaded) { loaded = loadFromEEPROM(); if (loaded) Serial.println("从 EEPROM 加载配置"); }
    if (!loaded) { Serial.println("使用默认配置"); saveAllSettings(); }
    Serial.println("授权卡: " + String(authorizedCards.size()) + " 张 (不含特权卡)");
}

bool loadFromSD() {
    if (!SD.exists(CONFIG_FILE) && !SD.exists(CARD_FILE)) return false;
    if (SD.exists(CONFIG_FILE)) {
        File f = SD.open(CONFIG_FILE, "r");
        if (f) {
            StaticJsonDocument<512> doc;
            if (!deserializeJson(doc, f)) {
                autoLockEnabled  = doc["autoLockEnabled"]  | autoLockEnabled;
                nightStartHour   = doc["nightStartHour"]   | nightStartHour;
                nightStartMinute = doc["nightStartMinute"] | nightStartMinute;
                nightEndHour     = doc["nightEndHour"]     | nightEndHour;
                nightEndMinute   = doc["nightEndMinute"]   | nightEndMinute;
                idleTimeoutMin   = doc["idleTimeoutMin"]   | idleTimeoutMin;
                a0Threshold      = doc["a0Threshold"]      | a0Threshold;
                a0TriggerBelow   = doc["a0TriggerBelow"]   | a0TriggerBelow;
            }
            f.close();
        }
    }
    if (SD.exists(CARD_FILE)) {
        File f = SD.open(CARD_FILE, "r");
        if (f) {
            while (f.available()) {
                String line = f.readStringUntil('\n');
                line.trim();
                if (line.length() > 0 && !line.startsWith("//")) {
                    // 防止旧数据中混入特权卡（避免网页能删）
                    int c = line.indexOf(',');
                    String uid = (c > 0) ? line.substring(c + 1) : line;
                    if (!isPrivilegedCard(uid)) authorizedCards.push_back(line);
                }
            }
            f.close();
        }
    }
    return true;
}

bool loadFromEEPROM() {
    EEPROM.begin(EEPROM_SIZE);
    if (EEPROM.read(0) != EEPROM_MAGIC) { EEPROM.end(); return false; }
    int addr = 1;
    autoLockEnabled  = EEPROM.read(addr++);
    nightStartHour   = EEPROM.read(addr++);
    nightStartMinute = EEPROM.read(addr++);
    nightEndHour     = EEPROM.read(addr++);
    nightEndMinute   = EEPROM.read(addr++);
    uint16_t tmp;
    EEPROM.get(addr, tmp); addr += 2; idleTimeoutMin = tmp;
    EEPROM.get(addr, tmp); addr += 2; a0Threshold = tmp;
    a0TriggerBelow = EEPROM.read(addr++);
    uint8_t cardCount = EEPROM.read(addr++);
    authorizedCards.clear();
    for (int c = 0; c < cardCount && c < MAX_CARDS_EEPROM; c++) {
        String name, uid;
        for (int i = 0; i < CARD_NAME_MAX; i++) { char ch = EEPROM.read(addr++); if (ch) name += ch; }
        for (int i = 0; i < CARD_UID_MAX; i++) { char ch = EEPROM.read(addr++); if (ch) uid += ch; }
        if (name.length() > 0 && uid.length() > 0 && !isPrivilegedCard(uid)) {
            authorizedCards.push_back(name + "," + uid);
        }
    }
    EEPROM.end();
    return true;
}

void saveAllSettings() {
    if (sdAvailable) saveToSD();
    saveToEEPROM();
}

bool saveToSD() {
    if (!sdAvailable) return false;
    File f = SD.open(CONFIG_FILE, FILE_WRITE);
    if (f) {
        StaticJsonDocument<512> doc;
        doc["autoLockEnabled"]  = autoLockEnabled;
        doc["nightStartHour"]   = nightStartHour;
        doc["nightStartMinute"] = nightStartMinute;
        doc["nightEndHour"]     = nightEndHour;
        doc["nightEndMinute"]   = nightEndMinute;
        doc["idleTimeoutMin"]   = idleTimeoutMin;
        doc["a0Threshold"]      = a0Threshold;
        doc["a0TriggerBelow"]   = a0TriggerBelow;
        serializeJson(doc, f); f.close();
    }
    SD.remove(CARD_FILE);
    f = SD.open(CARD_FILE, FILE_WRITE);
    if (f) {
        f.println("// 每行格式: 姓名,卡号");
        for (String e : authorizedCards) f.println(e);
        f.close();
    }
    return true;
}

void saveToEEPROM() {
    EEPROM.begin(EEPROM_SIZE);
    int addr = 0;
    EEPROM.write(addr++, EEPROM_MAGIC);
    EEPROM.write(addr++, autoLockEnabled);
    EEPROM.write(addr++, nightStartHour);
    EEPROM.write(addr++, nightStartMinute);
    EEPROM.write(addr++, nightEndHour);
    EEPROM.write(addr++, nightEndMinute);
    EEPROM.put(addr, (uint16_t)idleTimeoutMin); addr += 2;
    EEPROM.put(addr, (uint16_t)a0Threshold);    addr += 2;
    EEPROM.write(addr++, a0TriggerBelow);
    uint8_t count = authorizedCards.size();
    if (count > MAX_CARDS_EEPROM) count = MAX_CARDS_EEPROM;
    EEPROM.write(addr++, count);
    for (uint8_t c = 0; c < count; c++) {
        int comma = authorizedCards[c].indexOf(',');
        String name = authorizedCards[c].substring(0, comma);
        String uid = authorizedCards[c].substring(comma + 1);
        for (int i = 0; i < CARD_NAME_MAX; i++) EEPROM.write(addr++, i < name.length() ? name.charAt(i) : 0);
        for (int i = 0; i < CARD_UID_MAX; i++)  EEPROM.write(addr++, i < uid.length()  ? uid.charAt(i)  : 0);
    }
    EEPROM.commit();
    EEPROM.end();
}

/************* Web 服务器 *************/
void setupWebServer() {
    server.on("/",           []() { server.send_P(200, "text/html", INDEX_HTML); });
    server.on("/index.html", []() { server.send_P(200, "text/html", INDEX_HTML); });

    server.on("/api/challenge", HTTP_GET, []() {
        currentNonce = genNonce();
        nonceTime = millis();
        server.send(200, "application/json", "{\"nonce\":\"" + currentNonce + "\"}");
    });

    server.on("/api/verify", HTTP_POST, []() {
        bool ok = false;
        if (server.hasArg("plain")) {
            DynamicJsonDocument doc(512);
            if (!deserializeJson(doc, server.arg("plain"))) {
                String nonce    = doc["nonce"].as<String>();
                String response = doc["response"].as<String>();
                if (nonce == currentNonce && millis() - nonceTime < NONCE_TTL_MS) {
                    String expected = sha256Hex(adminPassHash + nonce);
                    if (response == expected) ok = true;
                }
                currentNonce = "";
            }
        }
        if (ok) {
            currentSession = genNonce();
            addLog("LOGIN", "WEB", "登录成功", "success");
            server.send(200, "application/json",
                "{\"success\":true,\"token\":\"" + currentSession + "\"}");
        } else {
            addLog("LOGIN", "WEB", "登录失败", "error");
            server.send(401, "application/json", "{\"success\":false,\"message\":\"密码错误或请求过期\"}");
        }
    });

    server.on("/api/status", HTTP_GET, []() {
        if (!checkAuth()) { server.send(401, "text/plain", "Unauthorized"); return; }
        String json = "{";
        json += "\"ip\":\"" + WiFi.localIP().toString() + "\",";
        json += "\"time\":\"" + getBeijingTime() + "\",";
        json += "\"locked\":" + String(isLocked ? "true" : "false") + ",";
        json += "\"ntpSynced\":" + String(ntpSynced ? "true" : "false") + ",";
        json += "\"autoLockEnabled\":" + String(autoLockEnabled ? "true" : "false") + ",";
        json += "\"a0Value\":" + String(analogRead(A0_PIN)) + ",";
        json += "\"inNightWindow\":" + String(isNightTime() ? "true" : "false") + ",";
        json += "\"sdAvailable\":" + String(sdAvailable ? "true" : "false") + ",";
        json += "\"rfidAvailable\":" + String(rfidAvailable ? "true" : "false") + ",";
        json += "\"privilegedCount\":" + String(PRIVILEGED_CARD_COUNT) + ",";
        String logs; getRecentLogsJSON(logs);
        json += "\"recentLogs\":" + logs + "}";
        server.send(200, "application/json", json);
    });

    server.on("/api/pendingCard", HTTP_GET, []() {
        if (!checkAuth()) { server.send(401, "text/plain", "Unauthorized"); return; }
        if (pendingCardUID.length() > 0 && millis() - pendingCardTime > PENDING_CARD_TTL_MS) {
            pendingCardUID = "";
        }
        server.send(200, "application/json", "{\"card\":\"" + pendingCardUID + "\"}");
    });

    // 卡片列表：不含特权卡
    server.on("/api/cards", HTTP_GET, []() {
        if (!checkAuth()) { server.send(401, "text/plain", "Unauthorized"); return; }
        String json = "[";
        for (size_t i = 0; i < authorizedCards.size(); i++) {
            if (i) json += ",";
            int c = authorizedCards[i].indexOf(',');
            json += "{\"userName\":\"" + authorizedCards[i].substring(0, c) +
                    "\",\"card\":\"" + authorizedCards[i].substring(c + 1) + "\"}";
        }
        json += "]";
        server.send(200, "application/json", json);
    });

    // 添加卡片：与特权卡冲突则拒绝
    server.on("/api/cards", HTTP_POST, []() {
        if (!checkAuth()) { server.send(401, "text/plain", "Unauthorized"); return; }
        if (!server.hasArg("plain")) { server.send(400, "application/json", "{\"error\":\"无效请求\"}"); return; }
        DynamicJsonDocument doc(256);
        if (deserializeJson(doc, server.arg("plain"))) { server.send(400, "application/json", "{\"error\":\"Invalid JSON\"}"); return; }
        String userName = doc["userName"].as<String>(); userName.trim();
        String card = doc["card"].as<String>(); card.trim();
        if (userName.length() == 0 || card.length() == 0) {
            server.send(400, "application/json", "{\"error\":\"姓名和卡号不能为空\"}"); return;
        }
        // 特权卡冲突检查
        if (isPrivilegedCard(card)) {
            server.send(400, "application/json",
                "{\"error\":\"此卡为特权卡，无法添加为普通卡\"}"); return;
        }
        for (size_t i = 0; i < authorizedCards.size(); i++) {
            int c = authorizedCards[i].indexOf(',');
            if (authorizedCards[i].substring(c + 1).equalsIgnoreCase(card)) {
                server.send(400, "application/json", "{\"error\":\"卡号已存在\"}"); return;
            }
        }
        if (!sdAvailable && authorizedCards.size() >= MAX_CARDS_EEPROM) {
            server.send(400, "application/json",
                "{\"error\":\"EEPROM 已满（最多 " + String(MAX_CARDS_EEPROM) + " 张）\"}"); return;
        }
        authorizedCards.push_back(userName + "," + card);
        saveAllSettings();
        addLog("CARD", "WEB", "添加 姓名=" + userName + " 卡号=" + card, "info");
        server.send(200, "application/json", "{\"success\":true}");
    });

    // 删除卡片：特权卡不可删
    server.on("/api/cards", HTTP_DELETE, []() {
        if (!checkAuth()) { server.send(401, "text/plain", "Unauthorized"); return; }
        if (!server.hasArg("plain")) { server.send(400, "application/json", "{\"error\":\"No card\"}"); return; }
        DynamicJsonDocument doc(256);
        if (deserializeJson(doc, server.arg("plain"))) { server.send(400, "application/json", "{\"error\":\"Invalid JSON\"}"); return; }
        String cardToDelete = doc["card"].as<String>(); cardToDelete.trim();
        // ★ 特权卡拒删
        if (isPrivilegedCard(cardToDelete)) {
            server.send(403, "application/json",
                "{\"error\":\"特权卡不可通过网页删除\"}"); return;
        }
        bool found = false;
        for (size_t i = 0; i < authorizedCards.size(); i++) {
            int c = authorizedCards[i].indexOf(',');
            if (authorizedCards[i].substring(c + 1) == cardToDelete) {
                authorizedCards.erase(authorizedCards.begin() + i);
                found = true; break;
            }
        }
        if (!found) { server.send(404, "application/json", "{\"error\":\"Card not found\"}"); return; }
        saveAllSettings();
        addLog("CARD", "WEB", "删除 卡号=" + cardToDelete, "info");
        server.send(200, "application/json", "{\"success\":true}");
    });

    // 导出：只导出普通卡
    server.on("/api/cards/export", HTTP_GET, []() {
        if (!checkAuth()) { server.send(401, "text/plain", "Unauthorized"); return; }
        String csv;
        csv.reserve(authorizedCards.size() * 40 + 32);
        csv += "姓名,卡号\n";
        for (String e : authorizedCards) csv += e + "\n";
        server.sendHeader("Content-Disposition", "attachment; filename=cards.csv");
        server.send(200, "text/csv; charset=utf-8", csv);
        addLog("CARD", "WEB", "导出 " + String(authorizedCards.size()) + " 张卡", "info");
    });

    // 导入：跳过特权卡冲突
    server.on("/api/cards/import", HTTP_POST, []() {
        if (!checkAuth()) { server.send(401, "text/plain", "Unauthorized"); return; }
        if (!server.hasArg("plain")) { server.send(400, "application/json", "{\"error\":\"无数据\"}"); return; }
        String content = server.arg("plain");
        int start = 0, added = 0, skipped = 0, privileged = 0;
        while (start < (int)content.length()) {
            int end = content.indexOf('\n', start);
            if (end < 0) end = content.length();
            String line = content.substring(start, end);
            line.trim();
            start = end + 1;
            if (line.length() == 0) continue;
            if (line.startsWith("//") || line.startsWith("姓名") || line.startsWith("name")) continue;
            int comma = line.indexOf(',');
            if (comma < 0) continue;
            String name = line.substring(0, comma); name.trim();
            String uid  = line.substring(comma + 1); uid.trim();
            if (name.length() == 0 || uid.length() == 0) continue;
            // 特权卡跳过
            if (isPrivilegedCard(uid)) { privileged++; continue; }
            bool exists = false;
            for (String e : authorizedCards) {
                int c = e.indexOf(',');
                if (e.substring(c + 1).equalsIgnoreCase(uid)) { exists = true; break; }
            }
            if (exists) { skipped++; continue; }
            authorizedCards.push_back(name + "," + uid);
            added++;
        }
        saveAllSettings();
        String resp = "{\"success\":true,\"added\":" + String(added) +
                      ",\"skipped\":" + String(skipped) +
                      ",\"privileged\":" + String(privileged) + "}";
        addLog("CARD", "WEB",
               "批量导入 新增=" + String(added) +
               " 跳过=" + String(skipped) +
               " 特权卡冲突=" + String(privileged), "info");
        server.send(200, "application/json", resp);
    });

    server.on("/api/lock", HTTP_POST, []() {
        if (!checkAuth()) { server.send(401, "text/plain", "Unauthorized"); return; }
        bool targetLocked = !isLocked;
        if (server.hasArg("plain")) {
            DynamicJsonDocument doc(128);
            if (!deserializeJson(doc, server.arg("plain")) && doc.containsKey("locked"))
                targetLocked = doc["locked"].as<bool>();
        }
        if (targetLocked == isLocked) {
            server.send(200, "application/json",
                "{\"success\":true,\"locked\":" + String(isLocked ? "true" : "false") + "}"); return;
        }
        if (targetLocked) door_lock("WEB", false);
        else              door_unlock("WEB");
        server.send(200, "application/json",
            "{\"success\":true,\"locked\":" + String(isLocked ? "true" : "false") + "}");
    });

    server.on("/api/config", HTTP_GET, []() {
        if (!checkAuth()) { server.send(401, "text/plain", "Unauthorized"); return; }
        StaticJsonDocument<512> doc;
        doc["autoLockEnabled"]  = autoLockEnabled;
        doc["nightStartHour"]   = nightStartHour;
        doc["nightStartMinute"] = nightStartMinute;
        doc["nightEndHour"]     = nightEndHour;
        doc["nightEndMinute"]   = nightEndMinute;
        doc["idleTimeoutMin"]   = idleTimeoutMin;
        doc["a0Threshold"]      = a0Threshold;
        doc["a0TriggerBelow"]   = a0TriggerBelow;
        String out; serializeJson(doc, out);
        server.send(200, "application/json", out);
    });

    server.on("/api/config", HTTP_POST, []() {
        if (!checkAuth()) { server.send(401, "text/plain", "Unauthorized"); return; }
        if (!server.hasArg("plain")) { server.send(400, "application/json", "{\"error\":\"无效请求\"}"); return; }
        StaticJsonDocument<512> doc;
        if (deserializeJson(doc, server.arg("plain"))) {
            server.send(400, "application/json", "{\"error\":\"Invalid JSON\"}"); return;
        }
        if (doc.containsKey("autoLockEnabled"))  autoLockEnabled  = doc["autoLockEnabled"].as<bool>();
        if (doc.containsKey("nightStartHour"))   nightStartHour   = constrain(doc["nightStartHour"].as<int>(), 0, 23);
        if (doc.containsKey("nightStartMinute")) nightStartMinute = constrain(doc["nightStartMinute"].as<int>(), 0, 59);
        if (doc.containsKey("nightEndHour"))     nightEndHour     = constrain(doc["nightEndHour"].as<int>(), 0, 23);
        if (doc.containsKey("nightEndMinute"))   nightEndMinute   = constrain(doc["nightEndMinute"].as<int>(), 0, 59);
        if (doc.containsKey("idleTimeoutMin"))   idleTimeoutMin   = constrain(doc["idleTimeoutMin"].as<int>(), 1, 1440);
        if (doc.containsKey("a0Threshold"))      a0Threshold      = constrain(doc["a0Threshold"].as<int>(), 0, 1023);
        if (doc.containsKey("a0TriggerBelow"))   a0TriggerBelow   = doc["a0TriggerBelow"].as<bool>();
        saveAllSettings();
        lastActivityTime = millis();
        server.send(200, "application/json", "{\"success\":true}");
    });

    httpUpdater.setup(&server);
    server.begin();
    Serial.println("HTTP 服务器已启动");
}

bool checkAuth() {
    if (server.hasHeader("Authorization")) {
        String h = server.header("Authorization");
        if (h.startsWith("Bearer ")) return h.substring(7) == currentSession;
    }
    return false;
}

/************* TCP 命令 *************/
String command_progress(String comm, String ip) {
    addLog("ACCESS", "TCP", "IP: " + ip + "  命令: " + comm, "success");
    comm.trim();
    if (comm == "lock") {
        door_lock("TCP", false);
        return "OK:LOCKED";
    }
    if (comm == "unlock") {
        door_unlock("TCP", false);
        return "OK:UNLOCKED";
    }
    if (comm == "status") {
        return String("OK:STATUS,locked=") + (isLocked ? "1" : "0");
    }
    return "ERROR:UNKNOWN_COMMAND";
}

void checkTcpCommand() {
    if (tcpCmdServer.hasClient()) {
        WiFiClient newClient = tcpCmdServer.available();
        if (tcpCmdClient && tcpCmdClient.connected()) {
            newClient.stop();
        } else {
            if (tcpCmdClient) tcpCmdClient.stop();
            tcpCmdClient = newClient;
            tcpRxBuf = "";
            lastTcpRxTime = millis();
            Serial.println("TCP 客户端接入: " + tcpCmdClient.remoteIP().toString());
        }
    }

    if (!tcpCmdClient || !tcpCmdClient.connected()) return;

    while (tcpCmdClient.available()) {
        char c = tcpCmdClient.read();
        lastTcpRxTime = millis();

        if (c == '\n' || c == '\r') {
            if (tcpRxBuf.length() == 0) continue;

            if (ESP.getFreeHeap() < 8192) {
                Serial.println("TCP 堆不足(<8KB)，断开");
                tcpRxBuf = "";
                tcpCmdClient.stop();
                lastTcpRxTime = 0;
                return;
            }

            String plain = tcpDecrypt(tcpRxBuf);
            tcpRxBuf = "";

            if (plain.length() == 0) {
                Serial.println("TCP 解密失败，断开");
                addLog("ACCESS", "TCP",
                       "IP: " + tcpCmdClient.remoteIP().toString() + "  解密失败", "warning");
                tcpCmdClient.stop();
                lastTcpRxTime = 0;
                return;
            }

            Serial.println("TCP 命令: " + plain);
            String reply = command_progress(plain, tcpCmdClient.remoteIP().toString());
            String encReply = tcpEncrypt(reply);

            if (encReply.length() > 0) {
                tcpCmdClient.println(encReply);
                tcpCmdClient.flush();
                Serial.println("TCP 回复: " + reply);
            } else {
                Serial.println("TCP 回复加密失败");
            }

            delay(20);
            tcpCmdClient.stop();
            lastTcpRxTime = 0;
            return;
        }

        tcpRxBuf += c;
        if (tcpRxBuf.length() > TCP_MAX_HEX) {
            Serial.println("TCP 消息超长，断开");
            tcpRxBuf = "";
            tcpCmdClient.stop();
            lastTcpRxTime = 0;
            return;
        }
    }

    if (lastTcpRxTime > 0 && millis() - lastTcpRxTime > TCP_IDLE_TIMEOUT) {
        Serial.println("TCP 客户端 3s 空闲超时断开");
        tcpCmdClient.stop();
        lastTcpRxTime = 0;
        tcpRxBuf = "";
    }
}

/************* 网络 *************/
void connectWiFi() {
    WiFi.begin(ssid, password);
    Serial.print("连接 WiFi");
    int attempts = 0;
    while (WiFi.status() != WL_CONNECTED && attempts < 20) {
        delay(500); Serial.print("."); attempts++;
    }
    if (WiFi.status() == WL_CONNECTED) Serial.println("\nWiFi 连接成功");
    else Serial.println("\nWiFi 连接失败 (不影响按键和 RFID)");
}

void updateTime() {
    if (WiFi.status() != WL_CONNECTED) return;
    if (timeClient.update()) {
        time_t t = timeClient.getEpochTime();
        if (t > 1600000000) {
            setTime(t);
            ntpSynced = true;
            lastNtpSyncTime = millis();
            addLog("NTP", "SYSTEM", "对时成功", "info");
            return;
        }
    }
    static bool failLogged = false;
    if (!failLogged) {
        addLog("NTP", "SYSTEM", "对时失败，稍后重试", "warning");
        failLogged = true;
    }
}

/************* 辅助 *************/
void beep(int times, int length) {
    for (int i = 0; i < times; i++) {
        for (int j = 0; j < length; j++) {
            digitalWrite(BUZZER_PIN, HIGH);
            delayMicroseconds(500);
            digitalWrite(BUZZER_PIN, LOW);
            delayMicroseconds(500);
        }
        if (i < times - 1) delay(200);
    }
}

void errorAlert(int times) {
    for (int i = 0; i < times; i++) { beep(3); delay(500); }
}
