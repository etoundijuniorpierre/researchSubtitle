// subguard : lit un fichier NON FIABLE sur stdin, renvoie des sous-titres propres sur stdout.
//
// Le processus s'enferme avant de lire le premier octet : integrite "Untrusted",
// aucun privilege, aucun processus enfant, memoire et CPU plafonnes, pas de code
// dynamique, DLL signees Microsoft uniquement. S'il ne peut pas s'enfermer, il refuse
// de travailler. Il n'ouvre aucun fichier et n'importe aucune fonction reseau.
//
// Sortie : "SGR1" u32 statut u32 nombre, puis soit un message d'erreur (u32 taille + ASCII),
// soit les entrees (u32 nom, u32 donnees, u32 format, u32 repliques, u32 retires, nom, donnees).

#ifndef UNICODE
#define UNICODE
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <windows.h>
#include <sddl.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {

using Bytes = std::vector<uint8_t>;

constexpr size_t kMaxInput = 32u << 20;
constexpr size_t kMaxEntry = 16u << 20;
constexpr size_t kMaxTotal = 64u << 20;
constexpr size_t kMaxEntries = 600;
constexpr size_t kMaxLine = 64u << 10;
constexpr size_t kMaxRatio = 200;

struct Refused : std::runtime_error {
    using std::runtime_error::runtime_error;
};

[[noreturn]] void refuse(const char* code) { throw Refused(code); }

// ───────────────────────────── Bac a sable ─────────────────────────────

bool drop_privileges_and_integrity() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(),
                          TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES | TOKEN_ADJUST_DEFAULT, &token))
        return false;
    bool ok = true;
    DWORD need = 0;
    GetTokenInformation(token, TokenPrivileges, nullptr, 0, &need);
    std::vector<uint8_t> buf(need ? need : 1);
    if (GetTokenInformation(token, TokenPrivileges, buf.data(), need, &need)) {
        auto* tp = reinterpret_cast<TOKEN_PRIVILEGES*>(buf.data());
        for (DWORD i = 0; i < tp->PrivilegeCount; ++i)
            tp->Privileges[i].Attributes = SE_PRIVILEGE_REMOVED;
        ok = AdjustTokenPrivileges(token, FALSE, tp, 0, nullptr, nullptr) != 0;
    } else {
        ok = false;
    }
    PSID sid = nullptr;
    if (ok && ConvertStringSidToSidW(L"S-1-16-0", &sid)) {
        TOKEN_MANDATORY_LABEL label{};
        label.Label.Attributes = SE_GROUP_INTEGRITY;
        label.Label.Sid = sid;
        ok = SetTokenInformation(token, TokenIntegrityLevel, &label,
                                 sizeof(label) + GetLengthSid(sid)) != 0;
        LocalFree(sid);
    } else {
        ok = false;
    }
    CloseHandle(token);
    return ok;
}

bool enter_job() {
    HANDLE job = CreateJobObjectW(nullptr, nullptr);
    if (!job) return false;
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION lim{};
    lim.BasicLimitInformation.LimitFlags =
        JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_PROCESS_MEMORY |
        JOB_OBJECT_LIMIT_PROCESS_TIME | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    lim.BasicLimitInformation.ActiveProcessLimit = 1;
    lim.BasicLimitInformation.PerProcessUserTimeLimit.QuadPart = 15LL * 10'000'000;
    lim.ProcessMemoryLimit = 512u << 20;
    if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, &lim, sizeof(lim)))
        return false;
    // La poignee reste volontairement ouverte jusqu'a la fin du processus.
    return AssignProcessToJobObject(job, GetCurrentProcess()) != 0;
}

template <class Policy>
bool mitigate(PROCESS_MITIGATION_POLICY id, Policy policy) {
    return SetProcessMitigationPolicy(id, &policy, sizeof(policy)) != 0;
}

bool lock_down(UINT codepage) {
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    HeapSetInformation(nullptr, HeapEnableTerminationOnCorruption, nullptr, 0);
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    // La table de caracteres se charge avant la perte des droits.
    wchar_t w[4];
    MultiByteToWideChar(codepage, 0, "a", 1, w, 4);

    if (!enter_job()) return false;

    PROCESS_MITIGATION_DYNAMIC_CODE_POLICY dyn{};
    dyn.ProhibitDynamicCode = 1;
    PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY sig{};
    sig.MicrosoftSignedOnly = 1;
    PROCESS_MITIGATION_IMAGE_LOAD_POLICY img{};
    img.NoRemoteImages = 1;
    img.NoLowMandatoryLabelImages = 1;
    PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY ext{};
    ext.DisableExtensionPoints = 1;
    if (!mitigate(ProcessDynamicCodePolicy, dyn) || !mitigate(ProcessSignaturePolicy, sig) ||
        !mitigate(ProcessImageLoadPolicy, img) || !mitigate(ProcessExtensionPointDisablePolicy, ext))
        return false;
    return drop_privileges_and_integrity();
}

// ───────────────────────────── Decompression ─────────────────────────────

class BitReader {
public:
    BitReader(const uint8_t* p, size_t n) : p_(p), n_(n) {}
    uint32_t bits(int need) {
        while (count_ < need) {
            if (pos_ >= n_) refuse("TRUNCATED");
            hold_ |= static_cast<uint64_t>(p_[pos_++]) << count_;
            count_ += 8;
        }
        const uint32_t v = static_cast<uint32_t>(hold_ & ((1ull << need) - 1));
        hold_ >>= need;
        count_ -= need;
        return v;
    }
    void align() { hold_ = 0; count_ = 0; }
    uint8_t byte() {
        if (pos_ >= n_) refuse("TRUNCATED");
        return p_[pos_++];
    }

private:
    const uint8_t* p_;
    size_t n_, pos_ = 0;
    uint64_t hold_ = 0;
    int count_ = 0;
};

struct Huffman {
    uint16_t count[16]{};
    std::vector<uint16_t> symbol;

    Huffman(const uint8_t* lens, size_t n, bool allow_incomplete) : symbol(n) {
        for (size_t i = 0; i < n; ++i) ++count[lens[i] & 15];
        int left = 1;
        for (int l = 1; l < 16; ++l) {
            left = (left << 1) - count[l];
            if (left < 0) refuse("CORRUPT");
        }
        const size_t used = n - count[0];
        if (left > 0 && !(allow_incomplete && used <= 1)) refuse("CORRUPT");
        uint16_t offs[16]{};
        for (int l = 1; l < 15; ++l) offs[l + 1] = static_cast<uint16_t>(offs[l] + count[l]);
        for (size_t i = 0; i < n; ++i)
            if (lens[i]) symbol[offs[lens[i] & 15]++] = static_cast<uint16_t>(i);
        count[0] = 0;
    }

    int decode(BitReader& in) const {
        int code = 0, first = 0, index = 0;
        for (int l = 1; l < 16; ++l) {
            code |= static_cast<int>(in.bits(1));
            const int c = count[l];
            if (code - c < first) return symbol.at(static_cast<size_t>(index + (code - first)));
            index += c;
            first = (first + c) << 1;
            code <<= 1;
        }
        refuse("CORRUPT");
    }
};

void inflate_codes(BitReader& in, Bytes& out, size_t cap, const Huffman& lit, const Huffman& dist) {
    static constexpr uint16_t lbase[29] = {3,  4,  5,  6,  7,  8,  9,  10, 11,  13,  15,  17,  19,  23, 27,
                                           31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258};
    static constexpr uint8_t lext[29] = {0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2,
                                         2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0};
    static constexpr uint16_t dbase[30] = {1,   2,   3,   4,   5,   7,    9,    13,   17,   25,
                                           33,  49,  65,  97,  129, 193,  257,  385,  513,  769,
                                           1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577};
    static constexpr uint8_t dext[30] = {0, 0, 0, 0, 1, 1, 2, 2,  3,  3,  4,  4,  5,  5,  6,
                                         6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13};
    for (;;) {
        int sym = lit.decode(in);
        if (sym < 256) {
            if (out.size() >= cap) refuse("BOMB");
            out.push_back(static_cast<uint8_t>(sym));
        } else if (sym == 256) {
            return;
        } else {
            sym -= 257;
            if (sym >= 29) refuse("CORRUPT");
            const size_t len = lbase[sym] + in.bits(lext[sym]);
            const int ds = dist.decode(in);
            if (ds >= 30) refuse("CORRUPT");
            const size_t d = dbase[ds] + in.bits(dext[ds]);
            if (d > out.size()) refuse("CORRUPT");
            if (len > cap - out.size()) refuse("BOMB");
            for (size_t i = 0; i < len; ++i) out.push_back(out[out.size() - d]);
        }
    }
}

Bytes inflate(const uint8_t* p, size_t n, size_t cap) {
    BitReader in(p, n);
    Bytes out;
    out.reserve(std::min(cap, n * 4));
    bool last = false;
    while (!last) {
        last = in.bits(1) != 0;
        const uint32_t type = in.bits(2);
        if (type == 0) {
            in.align();
            const uint32_t a = in.byte(), b = in.byte(), c = in.byte(), d = in.byte();
            const uint32_t len = a | (b << 8), nlen = c | (d << 8);
            if (len != (~nlen & 0xFFFFu)) refuse("CORRUPT");
            if (len > cap - out.size()) refuse("BOMB");
            for (uint32_t i = 0; i < len; ++i) out.push_back(in.byte());
        } else if (type == 1) {
            uint8_t l[288], d[30];
            for (int i = 0; i < 288; ++i) l[i] = i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8;
            std::fill(std::begin(d), std::end(d), uint8_t{5});
            // Le code de distance fixe compte 30 symboles sur 32 : table volontairement partielle.
            uint8_t d32[32];
            std::fill(std::begin(d32), std::end(d32), uint8_t{5});
            inflate_codes(in, out, cap, Huffman(l, 288, false), Huffman(d32, 32, false));
        } else if (type == 2) {
            const uint32_t nlen = in.bits(5) + 257, ndist = in.bits(5) + 1, ncode = in.bits(4) + 4;
            if (nlen > 286 || ndist > 30) refuse("CORRUPT");
            static constexpr uint8_t order[19] = {16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15};
            uint8_t cl[19]{};
            for (uint32_t i = 0; i < ncode; ++i) cl[order[i]] = static_cast<uint8_t>(in.bits(3));
            const Huffman clh(cl, 19, false);
            std::vector<uint8_t> lens(nlen + ndist, 0);
            size_t i = 0;
            while (i < lens.size()) {
                const int sym = clh.decode(in);
                if (sym < 16) {
                    lens[i++] = static_cast<uint8_t>(sym);
                    continue;
                }
                uint8_t prev = 0;
                size_t rep;
                if (sym == 16) {
                    if (i == 0) refuse("CORRUPT");
                    prev = lens[i - 1];
                    rep = 3 + in.bits(2);
                } else if (sym == 17) {
                    rep = 3 + in.bits(3);
                } else {
                    rep = 11 + in.bits(7);
                }
                if (rep > lens.size() - i) refuse("CORRUPT");
                while (rep--) lens[i++] = prev;
            }
            if (lens[256] == 0) refuse("CORRUPT");
            inflate_codes(in, out, cap, Huffman(lens.data(), nlen, true),
                          Huffman(lens.data() + nlen, ndist, true));
        } else {
            refuse("CORRUPT");
        }
    }
    return out;
}

uint32_t crc32(const Bytes& b) {
    static const auto table = [] {
        std::vector<uint32_t> t(256);
        for (uint32_t i = 0; i < 256; ++i) {
            uint32_t c = i;
            for (int k = 0; k < 8; ++k) c = (c & 1) ? 0xEDB88320u ^ (c >> 1) : c >> 1;
            t[i] = c;
        }
        return t;
    }();
    uint32_t c = 0xFFFFFFFFu;
    for (uint8_t x : b) c = table[(c ^ x) & 0xFF] ^ (c >> 8);
    return ~c;
}

// ───────────────────────────── Texte ─────────────────────────────

bool valid_utf8(std::string_view s) {
    for (size_t i = 0; i < s.size();) {
        const auto c = static_cast<uint8_t>(s[i]);
        const size_t n = c < 0x80 ? 1 : (c >= 0xC2 && c <= 0xDF) ? 2 : (c & 0xF0) == 0xE0 ? 3 : (c >= 0xF0 && c <= 0xF4) ? 4 : 0;
        if (n == 0 || n > s.size() - i) return false;
        uint32_t cp = n == 1 ? c : c & (0x7F >> n);
        for (size_t k = 1; k < n; ++k) {
            const auto t = static_cast<uint8_t>(s[i + k]);
            if ((t & 0xC0) != 0x80) return false;
            cp = (cp << 6) | (t & 0x3F);
        }
        if ((n == 3 && (cp < 0x800 || (cp >= 0xD800 && cp <= 0xDFFF))) || (n == 4 && (cp < 0x10000 || cp > 0x10FFFF)))
            return false;
        i += n;
    }
    return true;
}

std::string from_wide(const std::wstring& w) {
    if (w.empty()) return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (n <= 0) refuse("ENCODING");
    std::string s(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), s.data(), n, nullptr, nullptr);
    return s;
}

std::string from_codepage(std::string_view s, UINT cp) {
    if (s.empty()) return {};
    const int n = MultiByteToWideChar(cp, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) refuse("ENCODING");
    std::wstring w(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(cp, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
    return from_wide(w);
}

// Retire les caracteres de controle ; pour un nom de fichier, aussi les caracteres
// interdits et les marques bidirectionnelles qui maquillent une extension.
std::string scrub(std::string_view s, bool filename) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size();) {
        const auto c = static_cast<uint8_t>(s[i]);
        const size_t n = std::min<size_t>(c < 0x80 ? 1 : c < 0xE0 ? 2 : c < 0xF0 ? 3 : 4, s.size() - i);
        const std::string_view ch = s.substr(i, n);
        i += n;
        if (n == 1) {
            if (c == 0x7F || (c < 0x20 && (filename || (c != '\n' && c != '\t')))) continue;
            if (filename && std::strchr("<>:\"/\\|?*", c)) {
                out += '_';
                continue;
            }
        } else if (n == 2 && c == 0xC2 && static_cast<uint8_t>(ch[1]) < 0xA0) {
            continue;  // controles C1
        } else if (ch == "\xEF\xBB\xBF") {
            continue;  // BOM au milieu du texte
        } else if (filename && n == 3 && c == 0xE2) {
            const auto a = static_cast<uint8_t>(ch[1]), b = static_cast<uint8_t>(ch[2]);
            if ((a == 0x80 && ((b >= 0x8B && b <= 0x8F) || (b >= 0xA8 && b <= 0xAE))) || (a == 0x81 && b >= 0xA0 && b <= 0xAF))
                continue;
        }
        out.append(ch);
    }
    return out;
}

// "portÃ©e" -> "portée" : texte UTF-8 pris a tort pour du Windows-1252 puis reconverti.
// Un vrai texte ne forme jamais, ligne entiere, de l'UTF-8 valide une fois remis en 1252.
std::string repair_line(std::string_view line) {
    if (std::all_of(line.begin(), line.end(), [](char c) { return static_cast<uint8_t>(c) < 0x80; }))
        return std::string(line);
    std::wstring w(line.size(), L'\0');
    const int wn = MultiByteToWideChar(CP_UTF8, 0, line.data(), static_cast<int>(line.size()), w.data(), static_cast<int>(w.size()));
    std::string back(line.size(), '\0');
    BOOL lossy = FALSE;
    const int n = wn <= 0 ? 0 : WideCharToMultiByte(1252, WC_NO_BEST_FIT_CHARS, w.data(), wn, back.data(),
                                                    static_cast<int>(back.size()), nullptr, &lossy);
    if (n <= 0 || lossy) return std::string(line);
    back.resize(static_cast<size_t>(n));
    return valid_utf8(back) ? back : std::string(line);
}

std::string repair(std::string_view text) {
    std::string out;
    out.reserve(text.size());
    for (size_t at = 0; at < text.size();) {
        const size_t nl = std::min(text.find('\n', at), text.size());
        out += repair_line(text.substr(at, nl - at));
        if (nl < text.size()) out += '\n';
        at = nl + 1;
    }
    return out;
}

std::string decode_text(const Bytes& b, UINT cp) {
    const std::string_view raw(reinterpret_cast<const char*>(b.data()), b.size());
    std::string text;
    if (b.size() >= 2 && ((b[0] == 0xFF && b[1] == 0xFE) || (b[0] == 0xFE && b[1] == 0xFF))) {
        const bool be = b[0] == 0xFE;
        std::wstring w;
        w.reserve(b.size() / 2);
        for (size_t i = 2; i + 1 < b.size(); i += 2)
            w += static_cast<wchar_t>(be ? (b[i] << 8) | b[i + 1] : b[i] | (b[i + 1] << 8));
        text = from_wide(w);
    } else {
        if (raw.find('\0') != std::string_view::npos) refuse("BINARY");
        text = valid_utf8(raw) ? std::string(raw) : from_codepage(raw, cp);
    }
    std::string norm;
    norm.reserve(text.size());
    for (size_t i = 0; i < text.size(); ++i) {
        if (text[i] == '\r') {
            norm += '\n';
            if (i + 1 < text.size() && text[i + 1] == '\n') ++i;
        } else {
            norm += text[i];
        }
    }
    return scrub(repair(norm), false);
}

char lower(char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c + 32) : c; }

std::string lowered(std::string_view s) {
    std::string r(s);
    for (char& c : r) c = lower(c);
    return r;
}

std::string_view trim(std::string_view s) {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) s.remove_suffix(1);
    return s;
}

bool is_digit(char c) { return c >= '0' && c <= '9'; }

std::vector<std::string_view> split_lines(std::string_view s) {
    std::vector<std::string_view> out;
    size_t start = 0;
    while (start <= s.size()) {
        size_t end = s.find('\n', start);
        if (end == std::string_view::npos) end = s.size();
        out.push_back(s.substr(start, std::min(end - start, kMaxLine)));
        start = end + 1;
    }
    return out;
}

bool has_link(std::string_view s) {
    const std::string l = lowered(s);
    for (const char* k : {"http://", "https://", "www.", "osdb.link", "opensubtitles", "t.me/"})
        if (l.find(k) != std::string::npos) return true;
    return false;
}

// Seules sortent les balises de la liste blanche, reecrites a la main. Tout autre '<' ou '{'
// est remplace : aucune balise ne peut se reconstituer apres filtrage.
// `fonts` memorise, pour une replique, quelles balises <font> ouvertes ont ete gardees.
std::string clean_markup(std::string_view s, std::vector<bool>& fonts) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size();) {
        const char c = s[i];
        if (c == '<') {
            const size_t end = s.find_first_of("<>", i + 1);
            if (end != std::string_view::npos && s[end] == '>' && end - i <= 200) {
                const std::string tag = lowered(trim(s.substr(i + 1, end - i - 1)));
                if (tag == "i" || tag == "b" || tag == "u" || tag == "s" || tag == "/i" || tag == "/b" ||
                    tag == "/u" || tag == "/s") {
                    out += '<' + tag + '>';
                } else if (tag == "/font") {
                    if (!fonts.empty()) {
                        if (fonts.back()) out += "</font>";
                        fonts.pop_back();
                    }
                } else if (tag.rfind("font", 0) == 0) {
                    const size_t at = tag.find("color");
                    std::string color;
                    if (at != std::string::npos) {
                        size_t k = at + 5;
                        while (k < tag.size() && (tag[k] == ' ' || tag[k] == '=' || tag[k] == '"' || tag[k] == '\'')) ++k;
                        while (k < tag.size() && color.size() < 20 &&
                               (is_digit(tag[k]) || (tag[k] >= 'a' && tag[k] <= 'z') || (tag[k] == '#' && color.empty())))
                            color += tag[k++];
                    }
                    fonts.push_back(!color.empty());
                    if (!color.empty()) out += "<font color=\"" + color + "\">";
                }
                i = end + 1;
                continue;
            }
            out += "\xE2\x80\xB9";  // ‹
            ++i;
        } else if (c == '{') {
            const size_t end = s.find('}', i + 1);
            if (end != std::string_view::npos && end - i <= 300) {
                const std::string_view in = s.substr(i + 1, end - i - 1);
                const bool code = !in.empty() && (in[0] == '\\' || (in.size() > 1 && in[1] == ':'));
                if (in.size() == 4 && in.substr(0, 3) == "\\an" && in[3] >= '1' && in[3] <= '9') {
                    out += "{\\an";
                    out += in[3];
                    out += '}';
                }
                if (code) {
                    i = end + 1;
                    continue;
                }
            }
            out += '(';
            ++i;
        } else if (c == '}') {
            out += ')';
            ++i;
        } else if (c == '-' && s.substr(i, 3) == "-->") {
            out += "\xE2\x86\x92";  // →
            i += 3;
        } else {
            out += c;
            ++i;
        }
    }
    return out;
}

// ───────────────────────────── Formats ─────────────────────────────

struct Clean {
    std::string text;
    uint32_t format = 1;  // 1 = srt, 2 = ass
    uint32_t cues = 0;
    uint32_t removed = 0;
};

bool number(std::string_view s, size_t& i, int max_digits, long& v) {
    v = 0;
    int n = 0;
    while (i < s.size() && is_digit(s[i]) && n < max_digits) {
        v = v * 10 + (s[i++] - '0');
        ++n;
    }
    return n > 0;
}

bool timecode(std::string_view s, size_t& i, long& ms) {
    while (i < s.size() && (s[i] == ' ' || s[i] == '\t')) ++i;
    long part[3] = {0, 0, 0};
    int n = 0;
    for (;;) {
        if (n == 3 || !number(s, i, 3, part[n])) return false;
        ++n;
        if (i < s.size() && s[i] == ':') ++i;
        else break;
    }
    if (n < 2) return false;
    const long h = n == 3 ? part[0] : 0, m = part[n - 2], sec = part[n - 1];
    long frac = 0;
    if (i < s.size() && (s[i] == ',' || s[i] == '.')) {
        ++i;
        const size_t before = i;
        if (number(s, i, 3, frac))
            for (size_t d = i - before; d < 3; ++d) frac *= 10;
        while (i < s.size() && is_digit(s[i])) ++i;
    }
    if (h > 99 || m > 59 || sec > 59) return false;
    ms = ((h * 60 + m) * 60 + sec) * 1000 + frac;
    return true;
}

bool time_line(std::string_view s, long& a, long& b) {
    size_t i = 0;
    if (!timecode(s, i, a)) return false;
    while (i < s.size() && (s[i] == ' ' || s[i] == '\t')) ++i;
    if (s.substr(std::min(i, s.size()), 3) != "-->") return false;
    i += 3;
    return timecode(s, i, b) && a <= b;
}

std::string stamp(long ms) {
    char buf[32];
    std::snprintf(buf, sizeof buf, "%02ld:%02ld:%02ld,%03ld", ms / 3600000, ms / 60000 % 60, ms / 1000 % 60, ms % 1000);
    return buf;
}

void emit_cue(Clean& out, long a, long b, const std::string& body, bool strip) {
    if (trim(body).empty()) return;
    if (strip && has_link(body)) {
        ++out.removed;
        return;
    }
    out.text += std::to_string(++out.cues) + '\n' + stamp(a) + " --> " + stamp(b) + '\n' + body + "\n\n";
}

Clean clean_srt(const std::vector<std::string_view>& lines, bool vtt, bool strip) {
    struct Mark { size_t line; long a, b; };
    std::vector<Mark> marks;
    for (size_t i = 0; i < lines.size(); ++i) {
        long a, b;
        if (lines[i].find("-->") != std::string_view::npos && time_line(lines[i], a, b)) marks.push_back({i, a, b});
    }
    Clean out;
    for (size_t m = 0; m < marks.size(); ++m) {
        size_t begin = marks[m].line + 1;
        size_t end = m + 1 < marks.size() ? marks[m + 1].line : lines.size();
        if (vtt) {
            size_t e = begin;
            while (e < end && !trim(lines[e]).empty()) ++e;
            end = e;
        } else if (m + 1 < marks.size() && end > begin) {
            const std::string_view idx = trim(lines[end - 1]);
            if (!idx.empty() && std::all_of(idx.begin(), idx.end(), is_digit)) --end;
        }
        std::string body;
        std::vector<bool> fonts;
        for (size_t i = begin; i < end; ++i) {
            const std::string line = clean_markup(trim(lines[i]).substr(0, 2000), fonts);
            if (trim(line).empty()) continue;
            if (!body.empty()) body += '\n';
            body += line;
        }
        emit_cue(out, marks[m].a, marks[m].b, body, strip);
    }
    return out;
}

Clean clean_microdvd(const std::vector<std::string_view>& lines, bool strip) {
    Clean out;
    double fps = 23.976;
    bool first = true;
    for (std::string_view l : lines) {
        l = trim(l);
        size_t i = 0;
        long f[2];
        bool ok = true;
        for (int k = 0; k < 2 && ok; ++k) {
            ok = i < l.size() && l[i] == '{';
            ++i;
            ok = ok && number(l, i, 8, f[k]) && i < l.size() && l[i] == '}';
            ++i;
        }
        if (!ok || i > l.size() || f[1] < f[0]) continue;
        const std::string_view text = l.substr(i);
        if (first && f[1] <= 1) {
            size_t k = 0;
            long whole = 0, dec = 0;
            if (number(text, k, 3, whole) && whole >= 10 && whole <= 120) {
                double d = 0;
                if (k < text.size() && text[k] == '.') {
                    const size_t s = ++k;
                    if (number(text, k, 3, dec)) {
                        d = static_cast<double>(dec);
                        for (size_t z = s; z < k; ++z) d /= 10;
                    }
                }
                fps = static_cast<double>(whole) + d;
                first = false;
                continue;
            }
        }
        first = false;
        std::vector<bool> fonts;
        std::string body = clean_markup(text.substr(0, 4000), fonts);
        std::replace(body.begin(), body.end(), '|', '\n');
        emit_cue(out, static_cast<long>(static_cast<double>(f[0]) * 1000 / fps),
                 static_cast<long>(static_cast<double>(f[1]) * 1000 / fps), body, strip);
    }
    return out;
}

// ASS : liste blanche de sections et de lignes. Polices et images embarquees, "Command:",
// chemins locaux de l'auteur et scripts karaoke disparaissent.
Clean clean_ass(const std::vector<std::string_view>& lines, bool strip) {
    static const char* const keys[] = {"title", "scripttype", "wrapstyle", "playresx", "playresy", "layoutresx",
                                       "layoutresy", "scaledborderandshadow", "ycbcr matrix", "collisions",
                                       "playdepth", "timer"};
    enum { None, Info, Styles, Events } sec = None;
    Clean out;
    out.format = 2;
    bool dropping = false;
    for (std::string_view raw : lines) {
        const std::string_view l = trim(raw);
        if (l.empty()) continue;
        if (l.front() == '[' && l.back() == ']') {
            const std::string name = lowered(l);
            sec = name == "[script info]" ? Info
                  : (name == "[v4+ styles]" || name == "[v4 styles]" || name == "[v4 styles+]") ? Styles
                  : name == "[events]" ? Events : None;
            dropping = sec == None;
            if (dropping) ++out.removed;
            else (out.text += out.text.empty() ? "" : "\n") += std::string(l) + '\n';
            continue;
        }
        if (dropping || sec == None) continue;
        const size_t colon = l.find(':');
        if (colon == std::string_view::npos) continue;
        const std::string key = lowered(l.substr(0, colon));
        bool keep = false;
        if (sec == Info) {
            keep = std::any_of(std::begin(keys), std::end(keys), [&](const char* k) { return key == k; }) && l.size() < 500;
        } else if (sec == Styles) {
            keep = (key == "format" || key == "style") && l.size() < 1000;
        } else if (key == "format") {
            keep = l.size() < 1000;
        } else if (key == "dialogue") {
            keep = std::count(l.begin(), l.end(), ',') >= 9;
            if (keep && strip && has_link(l)) keep = false;
            if (keep) ++out.cues;
            else ++out.removed;
        } else if (key != "comment") {
            ++out.removed;
        }
        if (keep) out.text.append(l).push_back('\n');
    }
    return out;
}

Clean clean_subtitle(const Bytes& raw, UINT cp, bool strip) {
    const std::string text = decode_text(raw, cp);
    const std::string head = lowered(std::string_view(text).substr(0, 4096));
    const std::string_view h = [&] {
        std::string_view v(head);
        while (!v.empty() && (v.front() == '\n' || v.front() == ' ' || v.front() == '\t')) v.remove_prefix(1);
        return v;
    }();
    const auto lines = split_lines(text);
    Clean out;
    if (h.rfind("<!doctype html", 0) == 0 || h.rfind("<html", 0) == 0) refuse("HTML");
    if (h.rfind("webvtt", 0) == 0) out = clean_srt(lines, true, strip);
    else if (h.rfind("[script info]", 0) == 0 || h.find("\n[script info]") != std::string_view::npos ||
             h.find("[events]") != std::string_view::npos) out = clean_ass(lines, strip);
    else if (h.size() > 2 && h[0] == '{' && is_digit(h[1])) out = clean_microdvd(lines, strip);
    else out = clean_srt(lines, false, strip);
    if (out.cues == 0) refuse("NOTSUB");
    return out;
}

// ───────────────────────────── Archives ─────────────────────────────

struct Entry {
    std::string name;
    Clean clean;
};

struct View {
    const Bytes& b;
    void need(size_t at, size_t n) const {
        if (at > b.size() || n > b.size() - at) refuse("CORRUPT");
    }
    uint32_t u16(size_t at) const {
        need(at, 2);
        return b[at] | (static_cast<uint32_t>(b[at + 1]) << 8);
    }
    uint32_t u32(size_t at) const { return u16(at) | (u16(at + 2) << 16); }
};

std::string safe_name(std::string_view raw, UINT cp) {
    const std::string s = valid_utf8(raw) ? std::string(raw) : from_codepage(raw, cp);
    const size_t slash = s.find_last_of("/\\");
    std::string base = scrub(slash == std::string::npos ? s : s.substr(slash + 1), true);
    while (!base.empty() && (base.front() == '.' || base.front() == ' ')) base.erase(0, 1);
    while (!base.empty() && (base.back() == '.' || base.back() == ' ')) base.pop_back();
    if (base.size() > 240) base = scrub(base.substr(base.size() - 240), true);
    return valid_utf8(base) ? base : std::string("sous-titre");
}

bool subtitle_ext(const std::string& name) {
    const std::string l = lowered(name);
    for (const char* e : {".srt", ".ass", ".ssa", ".vtt", ".sub", ".txt"})
        if (l.size() > 4 && l.compare(l.size() - 4, 4, e) == 0) return true;
    return false;
}

std::vector<Entry> read_zip(const Bytes& b, UINT cp, bool strip) {
    const View v{b};
    if (b.size() < 22) refuse("CORRUPT");
    size_t eocd = std::string::npos;
    const size_t floor = b.size() > 65557 ? b.size() - 65557 : 0;
    for (size_t i = b.size() - 22 + 1; i-- > floor;)
        if (v.u32(i) == 0x06054b50) {
            eocd = i;
            break;
        }
    if (eocd == std::string::npos) refuse("CORRUPT");
    const size_t count = v.u16(eocd + 10);
    size_t at = v.u32(eocd + 16);
    if (count > kMaxEntries) refuse("BOMB");
    std::vector<Entry> out;
    size_t total = 0;
    bool encrypted = false;
    for (size_t i = 0; i < count; ++i) {
        if (v.u32(at) != 0x02014b50) refuse("CORRUPT");
        const uint32_t flags = v.u16(at + 8), method = v.u16(at + 10), crc = v.u32(at + 16);
        const size_t csize = v.u32(at + 20), usize = v.u32(at + 24);
        const size_t nlen = v.u16(at + 28), elen = v.u16(at + 30), clen = v.u16(at + 32), local = v.u32(at + 42);
        v.need(at + 46, nlen);
        const std::string name = safe_name({reinterpret_cast<const char*>(b.data() + at + 46), nlen}, cp);
        at += 46 + nlen + elen + clen;
        if (!subtitle_ext(name)) continue;
        if (flags & 1) {
            encrypted = true;
            continue;
        }
        if (method != 0 && method != 8) continue;
        if (usize > kMaxEntry || (csize && usize / csize > kMaxRatio)) refuse("BOMB");
        if (usize > kMaxTotal - total) refuse("BOMB");
        if (v.u32(local) != 0x04034b50) refuse("CORRUPT");
        const size_t data = local + 30 + v.u16(local + 26) + v.u16(local + 28);
        v.need(data, csize);
        Bytes plain = method == 0 ? Bytes(b.begin() + static_cast<ptrdiff_t>(data), b.begin() + static_cast<ptrdiff_t>(data + csize))
                                  : inflate(b.data() + data, csize, usize);
        if (plain.size() != usize || crc32(plain) != crc) refuse("CORRUPT");
        total += plain.size();
        try {
            out.push_back({name, clean_subtitle(plain, cp, strip)});
        } catch (const Refused&) {
            // Un fichier annexe illisible (nfo, pub) n'invalide pas le reste du pack.
        }
    }
    if (out.empty()) refuse(encrypted ? "ENCRYPTED" : "NOTSUB");
    return out;
}

std::vector<Entry> process(const Bytes& b, UINT cp, bool strip) {
    const std::string_view s(reinterpret_cast<const char*>(b.data()), b.size());
    if (s.empty()) refuse("EMPTY");
    if (s.substr(0, 4) == "PK\x03\x04") return read_zip(b, cp, strip);
    if (s.substr(0, 4) == "Rar!") refuse("RAR");
    if (s.substr(0, 4) == "7z\xBC\xAF") refuse("7Z");
    if (s.substr(0, 2) == "MZ" || s.substr(0, 4) == "\x7F" "ELF") refuse("EXECUTABLE");
    if (s.substr(0, 4) == "%PDF") refuse("BINARY");
    if (b.size() > kMaxEntry) refuse("BOMB");
    return {{std::string(), clean_subtitle(b, cp, strip)}};
}

// ───────────────────────────── Entrees / sorties ─────────────────────────────

void put32(std::string& o, uint32_t v) {
    for (int i = 0; i < 4; ++i) o += static_cast<char>((v >> (8 * i)) & 0xFF);
}

std::string pack(const std::vector<Entry>& entries) {
    std::string o = "SGR1";
    put32(o, 0);
    put32(o, static_cast<uint32_t>(entries.size()));
    for (const auto& e : entries) {
        put32(o, static_cast<uint32_t>(e.name.size()));
        put32(o, static_cast<uint32_t>(e.clean.text.size()));
        put32(o, e.clean.format);
        put32(o, e.clean.cues);
        put32(o, e.clean.removed);
        o += e.name;
        o += e.clean.text;
    }
    return o;
}

std::string pack_error(std::string_view code) {
    std::string o = "SGR1";
    put32(o, 1);
    put32(o, 0);
    put32(o, static_cast<uint32_t>(code.size()));
    o += code;
    return o;
}

}  // namespace

#ifndef SUBGUARD_NO_MAIN

static bool write_all(const std::string& o) {
    const HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    for (size_t at = 0; at < o.size();) {
        DWORD n = 0;
        const DWORD want = static_cast<DWORD>(std::min<size_t>(o.size() - at, 1u << 16));
        if (!WriteFile(h, o.data() + at, want, &n, nullptr) || n == 0) return false;
        at += n;
    }
    return true;
}

static Bytes read_all() {
    const HANDLE h = GetStdHandle(STD_INPUT_HANDLE);
    Bytes in;
    uint8_t buf[1 << 16];
    DWORD n = 0;
    while (ReadFile(h, buf, sizeof buf, &n, nullptr) && n) {
        if (in.size() + n > kMaxInput) refuse("TOOBIG");
        in.insert(in.end(), buf, buf + n);
    }
    return in;
}

// Autotest : une fois enferme, le processus tente ce qu'un exploit tenterait.
static std::string probe(const wchar_t* victim) {
    std::string r;
    const HANDLE f = CreateFileW(victim, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
    r += f == INVALID_HANDLE_VALUE ? "write=blocked;" : "write=ALLOWED;";
    if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    wchar_t cmd[] = L"C:\\Windows\\System32\\cmd.exe /c exit";
    STARTUPINFOW si{};
    si.cb = sizeof si;
    PROCESS_INFORMATION pi{};
    const bool spawned = CreateProcessW(nullptr, cmd, nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    r += spawned ? "spawn=ALLOWED;" : "spawn=blocked;";
    const void* x = VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    r += x ? "jit=ALLOWED;" : "jit=blocked;";
    const void* big = VirtualAlloc(nullptr, 600u << 20, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    r += big ? "memory=ALLOWED" : "memory=blocked";
    return r;
}

int wmain(int argc, wchar_t** argv) {
    UINT cp = 1252;
    bool strip = false;
    const wchar_t* victim = nullptr;
    for (int i = 1; i < argc; ++i) {
        const std::wstring a = argv[i];
        if (a == L"--strip-links") strip = true;
        else if (a == L"--cp" && i + 1 < argc) cp = static_cast<UINT>(_wtoi(argv[++i]));
        else if (a == L"--probe" && i + 1 < argc) victim = argv[++i];
    }
    static constexpr UINT allowed[] = {874, 932, 936, 949, 950, 1250, 1251, 1252, 1253, 1254, 1255, 1256, 1257, 1258};
    if (std::find(std::begin(allowed), std::end(allowed), cp) == std::end(allowed)) cp = 1252;

    std::string out;
    int rc = 0;
    if (!lock_down(cp)) {
        out = pack_error("SANDBOX");
        rc = 3;
    } else if (victim) {
        out = probe(victim);
    } else {
        try {
            out = pack(process(read_all(), cp, strip));
        } catch (const Refused& e) {
            out = pack_error(e.what());
        } catch (const std::exception&) {
            out = pack_error("INTERNAL");
        }
    }
    if (!write_all(out)) rc = 4;
    ExitProcess(static_cast<UINT>(rc));
}

#endif
