// s3fs v1.97 external-credential ABI, pinned at
// 0d96734dade0546a949932b56cdb5c8dd5f54e9b (src/s3fs_extcred.h).
// Build with c++ -std=c++14 -O2 -fPIC -shared -fvisibility=hidden -pthread,
// using credential_file.cpp and -o libbrainlife-ga-credentials.so.
// credlib_opts is an absolute path to a root-owned 0600 credential file:
// access key ID, secret key, session token, expiration epoch, one per line.
// The issuer replaces the file atomically. No credential is logged or cached.

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <limits>
#include <mutex>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

#ifndef BRAINLIFE_CREDENTIAL_OWNER_UID
#define BRAINLIFE_CREDENTIAL_OWNER_UID 0
#endif

namespace {
constexpr uid_t owner_uid = BRAINLIFE_CREDENTIAL_OWNER_UID;
constexpr size_t maximum_file_size = 16384;
std::mutex credential_mutex;
std::string credential_path;

class Descriptor {
public:
    explicit Descriptor(int value) : value_(value) {}
    ~Descriptor() { if (value_ >= 0) close(value_); }
    Descriptor(const Descriptor&) = delete;
    Descriptor& operator=(const Descriptor&) = delete;
    int get() const { return value_; }
    void replace(int value) {
        if (value_ >= 0) close(value_);
        value_ = value;
    }
private:
    int value_;
};

void erase(std::string& value) {
    if (!value.empty()) {
        volatile char* bytes = &value[0];
        for (size_t index = 0; index < value.size(); ++index) bytes[index] = 0;
    }
}

struct CredentialData {
    std::string contents;
    std::array<std::string, 4> fields;
    long long expiration = 0;
    ~CredentialData() {
        erase(contents);
        for (auto& field : fields) erase(field);
    }
};

bool failure(char** error, const char* message) {
    if (error) *error = strdup(message);
    return false;
}

bool valid_path(const std::string& path) {
    if (path.size() < 2 || path.size() > 4096 || path.front() != '/' || path.back() == '/') return false;
    if (path.find_first_of("\r\n,") != std::string::npos) return false;
    size_t start = 1;
    while (start < path.size()) {
        const size_t slash = path.find('/', start);
        const std::string part = path.substr(start, slash == std::string::npos ? slash : slash - start);
        if (part.empty() || part == "." || part == "..") return false;
        if (slash == std::string::npos) break;
        start = slash + 1;
    }
    return true;
}

bool read_credentials(CredentialData& data, char** error) {
    // Walk with openat so neither the file nor any parent can be a symlink.
    Descriptor directory(open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    if (directory.get() < 0) return failure(error, "Credential directory is unavailable");
    size_t start = 1;
    size_t slash;
    while ((slash = credential_path.find('/', start)) != std::string::npos) {
        const std::string part = credential_path.substr(start, slash - start);
        const int next = openat(directory.get(), part.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        if (next < 0) return failure(error, "Credential directory is unavailable or unsafe");
        directory.replace(next);
        start = slash + 1;
    }
    struct stat parent{};
    if (fstat(directory.get(), &parent) || parent.st_uid != owner_uid || (parent.st_mode & 0022)) {
        return failure(error, "Credential directory must be owned and writable only by the mount operator");
    }
    const std::string filename = credential_path.substr(start);
    Descriptor file(openat(directory.get(), filename.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK));
    if (file.get() < 0) return failure(error, "Credential file is unavailable or unsafe");
    struct stat info{};
    if (fstat(file.get(), &info) || !S_ISREG(info.st_mode) || info.st_uid != owner_uid
            || (info.st_mode & 07777) != 0600 || info.st_nlink != 1) {
        return failure(error, "Credential file must be a single-link owner-only regular file");
    }
    if (info.st_size <= 0 || static_cast<unsigned long long>(info.st_size) > maximum_file_size) {
        return failure(error, "Credential file has an invalid size");
    }
    data.contents.resize(static_cast<size_t>(info.st_size));
    size_t consumed = 0;
    while (consumed < data.contents.size()) {
        const ssize_t count = read(file.get(), &data.contents[consumed], data.contents.size() - consumed);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) return failure(error, "Credential file could not be read completely");
        consumed += static_cast<size_t>(count);
    }
    char extra;
    ssize_t remaining;
    do { remaining = read(file.get(), &extra, 1); } while (remaining < 0 && errno == EINTR);
    if (remaining != 0) return failure(error, "Credential file changed while being read");
    if (data.contents.back() == '\n') data.contents.pop_back();
    if (data.contents.find('\0') != std::string::npos) return failure(error, "Credential file is malformed");
    start = 0;
    for (size_t index = 0; index < data.fields.size(); ++index) {
        const size_t end = data.contents.find('\n', start);
        if ((index < 3) == (end == std::string::npos)) return failure(error, "Credential file must contain four fields");
        data.fields[index] = data.contents.substr(start, end == std::string::npos ? end : end - start);
        start = end == std::string::npos ? data.contents.size() : end + 1;
    }
    const auto alphanumeric = [](unsigned char value) {
        return (value >= 'A' && value <= 'Z') || (value >= 'a' && value <= 'z') || (value >= '0' && value <= '9');
    };
    const auto base64 = [alphanumeric](unsigned char value) {
        return alphanumeric(value) || value == '+' || value == '/' || value == '=';
    };
    const std::string& access = data.fields[0];
    const std::string& secret = data.fields[1];
    const std::string& token = data.fields[2];
    if (access.size() < 16 || access.size() > 128 || access.compare(0, 4, "ASIA") != 0
            || !std::all_of(access.begin(), access.end(), alphanumeric)
            || secret.size() < 16 || secret.size() > 256 || !std::all_of(secret.begin(), secret.end(), base64)
            || token.size() < 16 || token.size() > 12288 || !std::all_of(token.begin(), token.end(), base64)) {
        return failure(error, "Credential fields are not valid temporary session credentials");
    }
    if (data.fields[3].empty()) return failure(error, "Credential expiration is invalid");
    for (const unsigned char digit : data.fields[3]) {
        if (digit < '0' || digit > '9' || data.expiration > (std::numeric_limits<long long>::max() - (digit - '0')) / 10) {
            return failure(error, "Credential expiration is invalid");
        }
        data.expiration = data.expiration * 10 + digit - '0';
    }
    const time_t now = time(nullptr);
    if (now < 0 || data.expiration < static_cast<long long>(now) + 60
            || data.expiration > static_cast<long long>(now) + 36 * 60 * 60 + 300) {
        return failure(error, "Credential expiration is outside the usable session window");
    }
    return true;
}
} // namespace

#define EXPORT extern "C" __attribute__((visibility("default")))

EXPORT const char* VersionS3fsCredential(bool detail) {
    return detail ? "brainlife-ga root-only credential file provider v1 (s3fs v1.97 ABI)" : "brainlife-ga-file-v1";
}

EXPORT bool InitS3fsCredential(const char* options, char** error) {
    if (error) *error = nullptr;
    try {
        std::lock_guard<std::mutex> lock(credential_mutex);
        credential_path.clear();
        if (geteuid() != owner_uid) return failure(error, "Credential provider must run as the mount operator");
        if (!options || !valid_path(options)) return failure(error, "Credential provider requires a safe absolute file path");
        credential_path = options;
        return true;
    } catch (...) {
        return failure(error, "Credential provider could not initialize");
    }
}

EXPORT bool FreeS3fsCredential(char** error) {
    if (error) *error = nullptr;
    try {
        std::lock_guard<std::mutex> lock(credential_mutex);
        credential_path.clear();
        return true;
    } catch (...) {
        return failure(error, "Credential provider could not release state");
    }
}

EXPORT bool UpdateS3fsCredential(char** access, char** secret, char** token, long long* expiration, char** error) {
    if (access) *access = nullptr;
    if (secret) *secret = nullptr;
    if (token) *token = nullptr;
    if (expiration) *expiration = 0;
    if (error) *error = nullptr;
    if (!access || !secret || !token || !expiration) return failure(error, "Credential output arguments are required");
    try {
        std::lock_guard<std::mutex> lock(credential_mutex);
        if (geteuid() != owner_uid || credential_path.empty()) return failure(error, "Credential provider is not initialized");
        CredentialData data;
        if (!read_credentials(data, error)) return false;
        *access = strdup(data.fields[0].c_str());
        *secret = strdup(data.fields[1].c_str());
        *token = strdup(data.fields[2].c_str());
        if (!*access || !*secret || !*token) {
            free(*access); free(*secret); free(*token);
            *access = *secret = *token = nullptr;
            return failure(error, "Credential allocation failed");
        }
        *expiration = data.expiration;
        return true;
    } catch (...) {
        return failure(error, "Credential provider could not load session credentials");
    }
}
