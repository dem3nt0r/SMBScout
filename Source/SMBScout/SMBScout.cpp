#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <cstdint>
#include <cstring>
#include <cstdio>
#include <string>
#include <vector>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <optional>

#include "ConsoleHelper.h"

#pragma comment(lib, "Ws2_32.lib")

namespace {

    // All host/IP/name strings in this tool are ASCII, so a plain char->wchar_t
    // widen is safe and avoids pulling in a full codepage-aware conversion just
    // to feed ConsoleHelper's wide-character printf family.
    std::wstring widen(const std::string& s) {
        return std::wstring(s.begin(), s.end());
    }

    constexpr int SMB_PORT = 445;
    constexpr DWORD DEFAULT_TIMEOUT_MS = 5000;
    constexpr DWORD DEFAULT_DELAY_MS = 0;
    constexpr size_t MAX_HOSTS = 65536; // safety cap (a /16 worth of hosts)

    // ---------------------------------------------------------------------
    // Little-endian helpers
    // ---------------------------------------------------------------------

    void put_u16(std::vector<uint8_t>& b, uint16_t v) {
        b.push_back(v & 0xFF);
        b.push_back((v >> 8) & 0xFF);
    }
    void put_u32(std::vector<uint8_t>& b, uint32_t v) {
        for (int i = 0; i < 4; i++) b.push_back((v >> (8 * i)) & 0xFF);
    }
    void put_u64(std::vector<uint8_t>& b, uint64_t v) {
        for (int i = 0; i < 8; i++) b.push_back((v >> (8 * i)) & 0xFF);
    }
    uint16_t get_u16(const uint8_t* p) { return p[0] | (p[1] << 8); }
    uint32_t get_u32(const uint8_t* p) {
        return p[0] | (p[1] << 8) | (p[2] << 16) | (uint32_t(p[3]) << 24);
    }

    // ---------------------------------------------------------------------
    // Target expansion: single IP / CIDR / last-octet range
    // ---------------------------------------------------------------------

    uint32_t ip_to_u32(const std::string& ip) {
        in_addr addr{};
        if (InetPtonA(AF_INET, ip.c_str(), &addr) != 1)
            throw std::runtime_error("Invalid IP address: " + ip);
        return ntohl(addr.s_addr);
    }

    std::string u32_to_ip(uint32_t v) {
        in_addr addr{};
        addr.s_addr = htonl(v);
        char buf[INET_ADDRSTRLEN];
        InetNtopA(AF_INET, &addr, buf, sizeof(buf));
        return std::string(buf);
    }

    std::vector<std::string> expand_cidr(const std::string& ip_part, int prefix) {
        if (prefix < 0 || prefix > 32)
            throw std::runtime_error("Invalid CIDR prefix: /" + std::to_string(prefix));

        uint32_t ip = ip_to_u32(ip_part);
        uint32_t mask = (prefix == 0) ? 0 : (0xFFFFFFFFu << (32 - prefix));
        uint32_t network = ip & mask;
        uint32_t broadcast = network | ~mask;

        std::vector<std::string> hosts;
        if (prefix >= 31) {
            // /31 and /32: no network/broadcast exclusion, every address is usable
            for (uint32_t addr = network; addr <= broadcast; addr++) {
                hosts.push_back(u32_to_ip(addr));
                if (addr == 0xFFFFFFFFu) break; // avoid overflow wraparound
            }
        }
        else {
            for (uint32_t addr = network + 1; addr < broadcast; addr++) {
                hosts.push_back(u32_to_ip(addr));
            }
        }
        return hosts;
    }

    std::vector<std::string> expand_last_octet_range(const std::string& base_ip,
        int start_octet, int end_octet) {
        if (start_octet < 0 || start_octet > 255 || end_octet < 0 || end_octet > 255)
            throw std::runtime_error("Octet out of range in target spec");
        if (start_octet > end_octet)
            throw std::runtime_error("Range start must be <= range end");

        size_t last_dot = base_ip.find_last_of('.');
        if (last_dot == std::string::npos)
            throw std::runtime_error("Invalid range base IP: " + base_ip);
        std::string prefix = base_ip.substr(0, last_dot + 1); // e.g. "192.168.0."

        std::vector<std::string> hosts;
        for (int o = start_octet; o <= end_octet; o++) {
            hosts.push_back(prefix + std::to_string(o));
        }
        return hosts;
    }

    // Parses one of:
    //   "192.168.1.10"        -> single host
    //   "192.168.1.0/24"      -> CIDR subnet
    //   "192.168.1.10-15"     -> last-octet range, expands to .10 .. .15
    std::vector<std::string> parse_targets(const std::string& target) {
        auto slash = target.find('/');
        if (slash != std::string::npos) {
            std::string ip_part = target.substr(0, slash);
            int prefix = std::stoi(target.substr(slash + 1));
            return expand_cidr(ip_part, prefix);
        }

        auto dash = target.find('-');
        if (dash != std::string::npos) {
            std::string left = target.substr(0, dash);
            std::string right = target.substr(dash + 1);

            // Right side may be a bare last octet ("15") or a full IP
            // ("192.168.1.15"); we only need the last octet either way.
            int end_octet;
            if (right.find('.') != std::string::npos) {
                size_t last_dot = right.find_last_of('.');
                end_octet = std::stoi(right.substr(last_dot + 1));
            }
            else {
                end_octet = std::stoi(right);
            }

            size_t last_dot = left.find_last_of('.');
            if (last_dot == std::string::npos)
                throw std::runtime_error("Invalid range target: " + target);
            int start_octet = std::stoi(left.substr(last_dot + 1));

            return expand_last_octet_range(left, start_octet, end_octet);
        }

        // Single IP -- validate it parses.
        ip_to_u32(target);
        return { target };
    }

    // ---------------------------------------------------------------------
    // NetBIOS Session Service framing (RFC 1001/1002 "direct hosting")
    // ---------------------------------------------------------------------

    void send_framed(SOCKET sock, const std::vector<uint8_t>& msg) {
        std::vector<uint8_t> framed;
        framed.push_back(0x00);
        uint32_t len = static_cast<uint32_t>(msg.size());
        framed.push_back((len >> 16) & 0xFF);
        framed.push_back((len >> 8) & 0xFF);
        framed.push_back(len & 0xFF);
        framed.insert(framed.end(), msg.begin(), msg.end());

        size_t sent = 0;
        while (sent < framed.size()) {
            int n = send(sock, reinterpret_cast<const char*>(framed.data() + sent),
                static_cast<int>(framed.size() - sent), 0);
            if (n == SOCKET_ERROR)
                throw std::runtime_error("send() failed, WSAError=" + std::to_string(WSAGetLastError()));
            sent += n;
        }
    }

    bool recv_exact(SOCKET sock, uint8_t* buf, size_t len) {
        size_t got = 0;
        while (got < len) {
            int n = recv(sock, reinterpret_cast<char*>(buf + got),
                static_cast<int>(len - got), 0);
            if (n <= 0) return false;
            got += n;
        }
        return true;
    }

    std::vector<uint8_t> recv_framed(SOCKET sock) {
        uint8_t hdr[4];
        if (!recv_exact(sock, hdr, 4)) throw std::runtime_error("connection closed waiting for header");
        uint32_t len = (uint32_t(hdr[1]) << 16) | (uint32_t(hdr[2]) << 8) | hdr[3];
        std::vector<uint8_t> body(len);
        if (len > 0 && !recv_exact(sock, body.data(), len))
            throw std::runtime_error("connection closed reading body");
        return body;
    }

    // ---------------------------------------------------------------------
    // SMB2 message builders
    // ---------------------------------------------------------------------

    std::vector<uint8_t> smb2_header(uint16_t command, uint64_t message_id) {
        std::vector<uint8_t> h;
        h.push_back(0xFE); h.push_back('S'); h.push_back('M'); h.push_back('B'); // ProtocolId
        put_u16(h, 64);      // StructureSize
        put_u16(h, 0);       // CreditCharge
        put_u32(h, 0);       // Status (unused in requests)
        put_u16(h, command); // Command
        put_u16(h, 1);       // CreditRequest
        put_u32(h, 0);       // Flags
        put_u32(h, 0);       // NextCommand
        put_u64(h, message_id); // MessageId
        put_u32(h, 0);       // ProcessId
        put_u32(h, 0);       // TreeId
        put_u64(h, 0);       // SessionId
        for (int i = 0; i < 16; i++) h.push_back(0); // Signature
        return h;
    }

    std::vector<uint8_t> build_negotiate_request() {
        std::vector<uint8_t> msg = smb2_header(0x0000 /*NEGOTIATE*/, 0);

        put_u16(msg, 36);   // StructureSize
        put_u16(msg, 4);    // DialectCount
        put_u16(msg, 1);    // SecurityMode: SIGNING_ENABLED
        put_u16(msg, 0);    // Reserved
        put_u32(msg, 0);    // Capabilities
        for (int i = 0; i < 16; i++) msg.push_back(0); // ClientGuid
        put_u64(msg, 0);    // ClientStartTime / reserved

        // Offer only pre-3.1.1 dialects so we don't need negotiate contexts.
        put_u16(msg, 0x0202);
        put_u16(msg, 0x0210);
        put_u16(msg, 0x0300);
        put_u16(msg, 0x0302);

        return msg;
    }

    // Sets NTLMSSP_NEGOTIATE_VERSION so the server includes its OS version /
    // build number in the Version field of its Challenge response.
    std::vector<uint8_t> build_ntlmssp_negotiate() {
        std::vector<uint8_t> b;
        const char sig[] = "NTLMSSP\0";
        b.insert(b.end(), sig, sig + 8);
        put_u32(b, 1); // MessageType = NEGOTIATE

        uint32_t flags = 0x00000001 | 0x00000004 | 0x00000200 |
            0x00008000 | 0x00080000 | 0x20000000 | 0x80000000 |
            0x02000000; // NTLMSSP_NEGOTIATE_VERSION
        put_u32(b, flags);

        put_u16(b, 0); put_u16(b, 0); put_u32(b, 40); // DomainNameFields (empty)
        put_u16(b, 0); put_u16(b, 0); put_u32(b, 40); // WorkstationFields (empty)

        // Version structure (8 bytes) -- describes *our* fake client version.
        b.push_back(10);   // ProductMajorVersion
        b.push_back(0);    // ProductMinorVersion
        put_u16(b, 19041); // ProductBuild
        b.push_back(0); b.push_back(0); b.push_back(0); // Reserved
        b.push_back(15);   // NTLMRevisionCurrent (NTLMSSP_REVISION_W2K3)

        return b; // 40 bytes total, no trailing strings
    }

    std::vector<uint8_t> build_session_setup_request(const std::vector<uint8_t>& ntlm_blob) {
        std::vector<uint8_t> msg = smb2_header(0x0001 /*SESSION_SETUP*/, 1);

        const uint16_t sec_buf_offset = 64 + 24; // header + fixed part
        put_u16(msg, 25);   // StructureSize
        msg.push_back(0);   // Flags
        msg.push_back(1);   // SecurityMode: SIGNING_ENABLED
        put_u32(msg, 0);    // Capabilities
        put_u32(msg, 0);    // Channel
        put_u16(msg, sec_buf_offset);
        put_u16(msg, static_cast<uint16_t>(ntlm_blob.size()));
        put_u64(msg, 0);    // PreviousSessionId

        msg.insert(msg.end(), ntlm_blob.begin(), ntlm_blob.end());
        return msg;
    }

    // ---------------------------------------------------------------------
    // NTLMSSP CHALLENGE parsing
    // ---------------------------------------------------------------------

    // ---------------------------------------------------------------------
    // Build-number -> friendly OS name lookup
    //
    // For NT 5.x/6.x, major.minor alone identifies the OS family. For NT 10.0,
    // Windows 10, Windows 11, and Server 2016/2019/2022/2025 all report
    // "10.0" -- only the build number tells them apart. This table is the
    // same public mapping tools like nmap's smb-os-discovery rely on.
    // Where a build is shared by a client and server SKU (or we simply can't
    // tell from this field alone), both are listed.
    // ---------------------------------------------------------------------

    struct BuildEntry {
        int min_build;
        const char* name;
    };

    // Sorted ascending by min_build. We pick the highest entry whose
    // min_build is <= the observed build.
    const BuildEntry kNt10Builds[] = {
        { 10240, "Windows 10 (1507)" },
        { 10586, "Windows 10 (1511)" },
        { 14393, "Windows 10 (1607) / Windows Server 2016" },
        { 15063, "Windows 10 (1703)" },
        { 16299, "Windows 10 (1709)" },
        { 17134, "Windows 10 (1803)" },
        { 17763, "Windows 10 (1809) / Windows Server 2019" },
        { 18362, "Windows 10 (1903)" },
        { 18363, "Windows 10 (1909)" },
        { 19041, "Windows 10 (2004)" },
        { 19042, "Windows 10 (20H2)" },
        { 19043, "Windows 10 (21H1)" },
        { 19044, "Windows 10 (21H2)" },
        { 19045, "Windows 10 (22H2)" },
        { 20348, "Windows Server 2022" },
        { 22000, "Windows 11 (21H2)" },
        { 22621, "Windows 11 (22H2)" },
        { 22631, "Windows 11 (23H2)" },
        { 26100, "Windows 11 (24H2) / Windows Server 2025" },
    };

    std::string os_name_from_version(int major, int minor, int build) {
        if (major == 10 && minor == 0) {
            const char* best = nullptr;
            for (const auto& e : kNt10Builds) {
                if (build >= e.min_build) best = e.name;
            }
            if (best) {
                // Exact table hits are precise; anything newer than our
                // newest known build is probably a later update of it.
                if (build > kNt10Builds[sizeof(kNt10Builds) / sizeof(kNt10Builds[0]) - 1].min_build)
                    return std::string(best) + " or newer";
                return best;
            }
            return "Windows 10/11 or Windows Server (pre-release/unrecognized build)";
        }
        if (major == 6 && minor == 3) return "Windows 8.1 / Windows Server 2012 R2";
        if (major == 6 && minor == 2) return "Windows 8 / Windows Server 2012";
        if (major == 6 && minor == 1) return "Windows 7 / Windows Server 2008 R2";
        if (major == 6 && minor == 0) return "Windows Vista / Windows Server 2008";
        if (major == 5 && minor == 2) return "Windows XP x64 / Windows Server 2003";
        if (major == 5 && minor == 1) return "Windows XP";

        std::ostringstream oss;
        oss << "Unknown Windows version (NT " << major << "." << minor << ")";
        return oss.str();
    }

    struct ChallengeInfo {
        std::string nb_computer_name;
        std::string dns_computer_name;
        std::string nb_domain_name;
        std::string dns_domain_name;

        bool has_version = false;
        int os_major = 0;
        int os_minor = 0;
        int os_build = 0;
    };

    std::string utf16le_to_ascii(const uint8_t* p, size_t byte_len) {
        std::string out;
        for (size_t i = 0; i + 1 < byte_len; i += 2) {
            out.push_back(static_cast<char>(p[i])); // good enough for hostnames
        }
        return out;
    }

    ChallengeInfo parse_ntlmssp_challenge(const uint8_t* buf, size_t len) {
        ChallengeInfo info;
        if (len < 48 || std::memcmp(buf, "NTLMSSP\0", 8) != 0)
            throw std::runtime_error("not an NTLMSSP message");
        if (get_u32(buf + 8) != 2)
            throw std::runtime_error("not an NTLMSSP CHALLENGE message");

        uint16_t target_info_len = get_u16(buf + 40);
        uint32_t target_info_off = get_u32(buf + 44);

        if (target_info_off + target_info_len > len)
            throw std::runtime_error("TargetInfo out of bounds");

        const uint8_t* p = buf + target_info_off;
        const uint8_t* end = p + target_info_len;

        while (p + 4 <= end) {
            uint16_t av_id = get_u16(p);
            uint16_t av_len = get_u16(p + 2);
            p += 4;
            if (av_id == 0) break; // MsvAvEOL
            if (p + av_len > end) break;

            switch (av_id) {
            case 1: info.nb_computer_name = utf16le_to_ascii(p, av_len); break;  // MsvAvNbComputerName
            case 2: info.nb_domain_name = utf16le_to_ascii(p, av_len); break;    // MsvAvNbDomainName
            case 3: info.dns_computer_name = utf16le_to_ascii(p, av_len); break; // MsvAvDnsComputerName
            case 4: info.dns_domain_name = utf16le_to_ascii(p, av_len); break;   // MsvAvDnsDomainName
            default: break;
            }
            p += av_len;
        }

        // Version field (8 bytes) sits right after the fixed part, at offset 48.
        uint32_t challenge_flags = get_u32(buf + 20);
        if (len >= 56 && (challenge_flags & 0x02000000)) {
            info.has_version = true;
            info.os_major = buf[48];
            info.os_minor = buf[49];
            info.os_build = get_u16(buf + 50);
        }

        return info;
    }

    // ---------------------------------------------------------------------
    // Per-host probe
    // ---------------------------------------------------------------------

    // Returns the parsed challenge info on success. Throws std::runtime_error
    // with a human-readable reason on any failure (connect, protocol, timeout).
    ChallengeInfo probe_host(const std::string& ip, DWORD timeout_ms) {
        SOCKET sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (sock == INVALID_SOCKET)
            throw std::runtime_error("socket() failed: " + std::to_string(WSAGetLastError()));

        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout_ms), sizeof(timeout_ms));
        setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&timeout_ms), sizeof(timeout_ms));

        sockaddr_in dest{};
        dest.sin_family = AF_INET;
        dest.sin_port = htons(SMB_PORT);
        if (InetPtonA(AF_INET, ip.c_str(), &dest.sin_addr) != 1) {
            closesocket(sock);
            throw std::runtime_error("invalid IP address");
        }

        // Non-blocking connect with a manual timeout so a single unreachable
        // host can't hang the whole subnet sweep longer than --timeout.
        u_long mode = 1;
        ioctlsocket(sock, FIONBIO, &mode);
        int rc = connect(sock, reinterpret_cast<sockaddr*>(&dest), sizeof(dest));
        if (rc == SOCKET_ERROR && WSAGetLastError() != WSAEWOULDBLOCK) {
            closesocket(sock);
            throw std::runtime_error("connect failed, WSAError=" + std::to_string(WSAGetLastError()));
        }
        fd_set writefds;
        FD_ZERO(&writefds);
        FD_SET(sock, &writefds);
        timeval tv{};
        tv.tv_sec = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;
        int sel = select(0, nullptr, &writefds, nullptr, &tv);
        if (sel <= 0) {
            closesocket(sock);
            throw std::runtime_error("connection timed out");
        }
        int so_error = 0;
        int so_error_len = sizeof(so_error);
        getsockopt(sock, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&so_error), &so_error_len);
        if (so_error != 0) {
            closesocket(sock);
            throw std::runtime_error("connect failed, error=" + std::to_string(so_error));
        }
        mode = 0;
        ioctlsocket(sock, FIONBIO, &mode); // back to blocking for send/recv with SO_RCVTIMEO

        try {
            send_framed(sock, build_negotiate_request());
            std::vector<uint8_t> neg_resp = recv_framed(sock);
            if (neg_resp.size() < 64 || get_u16(neg_resp.data() + 12) != 0x0000)
                throw std::runtime_error("unexpected reply to NEGOTIATE");
            uint32_t neg_status = get_u32(neg_resp.data() + 8);
            if (neg_status != 0) {
                std::ostringstream oss;
                oss << "NEGOTIATE failed, NTSTATUS=0x" << std::hex << neg_status;
                throw std::runtime_error(oss.str());
            }

            auto ntlm_negotiate = build_ntlmssp_negotiate();
            send_framed(sock, build_session_setup_request(ntlm_negotiate));
            std::vector<uint8_t> ss_resp = recv_framed(sock);

            if (ss_resp.size() < 64)
                throw std::runtime_error("session setup response too short");

            const uint8_t* body = ss_resp.data() + 64;
            size_t body_len = ss_resp.size() - 64;
            if (body_len < 8)
                throw std::runtime_error("no security buffer in session setup response "
                    "(target may not support NTLM, or signing is required)");

            uint16_t sec_buf_offset = get_u16(body + 4);
            uint16_t sec_buf_len = get_u16(body + 6);
            if (static_cast<size_t>(sec_buf_offset) + sec_buf_len > ss_resp.size())
                throw std::runtime_error("security buffer out of bounds in response");

            ChallengeInfo info = parse_ntlmssp_challenge(ss_resp.data() + sec_buf_offset, sec_buf_len);
            closesocket(sock);
            return info;

        }
        catch (...) {
            closesocket(sock);
            throw;
        }
    }

    class WinsockGuard {
    public:
        WinsockGuard() {
            WSADATA wsa;
            int rc = WSAStartup(MAKEWORD(2, 2), &wsa);
            if (rc != 0) throw std::runtime_error("WSAStartup failed: " + std::to_string(rc));
        }
        ~WinsockGuard() { WSACleanup(); }
    };

    void print_usage(const char* prog) {
        ConsoleHelper::Error(
            L"Usage: %hs <target> [--timeout <ms>] [--delay <ms>]\n\n"
            L"  <target> can be:\n"
            L"    192.168.1.10          single host\n"
            L"    192.168.1.0/24        CIDR subnet\n"
            L"    192.168.1.10-15       last-octet range (expands to .10 .. .15)\n\n"
            L"  --timeout <ms>  connect/recv timeout per host (default %lu)\n"
            L"  --delay   <ms>  pause between hosts (default %lu)\n",
            prog, DEFAULT_TIMEOUT_MS, DEFAULT_DELAY_MS);
    }

} // namespace

int main(int argc, char* argv[]) {
    if (argc < 2) {
        print_usage(argv[0]);
        return 1;
    }

    std::string target = argv[1];
    DWORD timeout_ms = DEFAULT_TIMEOUT_MS;
    DWORD delay_ms = DEFAULT_DELAY_MS;

    for (int i = 2; i < argc; i++) {
        std::string arg = argv[i];
        if (arg == "--timeout" && i + 1 < argc) {
            timeout_ms = static_cast<DWORD>(std::stoul(argv[++i]));
        }
        else if (arg == "--delay" && i + 1 < argc) {
            delay_ms = static_cast<DWORD>(std::stoul(argv[++i]));
        }
        else {
            ConsoleHelper::Error(L"Unknown or incomplete argument: %hs\n", arg.c_str());
            print_usage(argv[0]);
            return 1;
        }
    }

    std::vector<std::string> hosts;
    try {
        hosts = parse_targets(target);
    }
    catch (const std::exception& ex) {
        ConsoleHelper::Error(L"Error parsing target '%hs': %hs\n", target.c_str(), ex.what());
        return 1;
    }

    if (hosts.empty()) {
        ConsoleHelper::Error(L"No hosts to scan.\n");
        return 1;
    }
    if (hosts.size() > MAX_HOSTS) {
        ConsoleHelper::Error(L"Refusing to scan %zu hosts (limit is %zu). Narrow your target range.\n",
            hosts.size(), MAX_HOSTS);
        return 1;
    }

    ConsoleHelper::Info(L"Scanning %zu host(s), timeout=%lums, delay=%lums\n\n",
        hosts.size(), timeout_ms, delay_ms);

    try {
        WinsockGuard wsaGuard; // WSAStartup/WSACleanup RAII

        for (size_t i = 0; i < hosts.size(); i++) {
            const std::string& ip = hosts[i];
            ConsoleHelper::Print(L"[%ls] ", widen(ip).c_str());
            try {
                ChallengeInfo info = probe_host(ip, timeout_ms);

                bool found_name = !info.nb_computer_name.empty() || !info.dns_computer_name.empty();
                if (!found_name) {
                    ConsoleHelper::Warning(L"no computer name in response\n");
                }
                else {
                    ConsoleHelper::Print(L"\n");
                    if (!info.nb_computer_name.empty())
                        ConsoleHelper::Success(L"    NetBIOS computer name: %ls\n", widen(info.nb_computer_name).c_str());
                    if (!info.dns_computer_name.empty())
                        ConsoleHelper::Success(L"    DNS computer name:     %ls\n", widen(info.dns_computer_name).c_str());
                    if (!info.nb_domain_name.empty())
                        ConsoleHelper::Success(L"    NetBIOS domain:        %ls\n", widen(info.nb_domain_name).c_str());
                    if (!info.dns_domain_name.empty())
                        ConsoleHelper::Success(L"    DNS domain:            %ls\n", widen(info.dns_domain_name).c_str());
                    if (info.has_version) {
                        ConsoleHelper::Success(L"    OS version:            %d.%d build %d  (%ls)\n",
                            info.os_major, info.os_minor, info.os_build,
                            widen(os_name_from_version(info.os_major, info.os_minor, info.os_build)).c_str());
                    }
                    else {
                        ConsoleHelper::Warning(L"    OS version:            (not disclosed by server)\n");
                    }
                }
            }
            catch (const std::exception& ex) {
                ConsoleHelper::Error(L"failed: %hs\n", ex.what());
            }

            if (delay_ms > 0 && i + 1 < hosts.size()) {
                Sleep(delay_ms);
            }
        }

    }
    catch (const std::exception& ex) {
        ConsoleHelper::Error(L"Error: %hs\n", ex.what());
        return 1;
    }

    return 0;
}