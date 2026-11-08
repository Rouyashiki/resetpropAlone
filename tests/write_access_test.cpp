// Exercise the Android setter with real shared mappings and a minimal Bionic writer.
// NOLINTNEXTLINE(bugprone-suspicious-include)
#include "../src/main.cpp"

#include <cassert>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <sstream>

struct prop_info {
    std::uint32_t serial;
    char value[92];
};

namespace {
constexpr std::size_t area_size = 128UL * 1024;
constexpr const char* property_name = "persist.sys.min.swap.free";
prop_info* property = nullptr;
std::uint32_t* global_serial = nullptr;
void* rejected_mapping = nullptr;
int direct_updates = 0;

void create_area(const std::string& path) {
    const int fd = open(path.c_str(), O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0600);
    assert(fd >= 0);
    assert(ftruncate(fd, area_size) == 0);
    const std::uint32_t header[] = {112, 0, 0x504f5250, 0xfc6ed0ab};
    assert(write(fd, header, sizeof(header)) == sizeof(header));
    close(fd);
}

class Mapping {
public:
    explicit Mapping(const std::string& path) {
        const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
        assert(fd >= 0);
        address_ = mmap(nullptr, area_size, PROT_READ, MAP_SHARED, fd, 0);
        close(fd);
        assert(address_ != MAP_FAILED);
    }
    Mapping(const Mapping&) = delete;
    Mapping& operator=(const Mapping&) = delete;
    Mapping(Mapping&&) = delete;
    Mapping& operator=(Mapping&&) = delete;
    ~Mapping() { assert(munmap(address_, area_size) == 0); }
    [[nodiscard]] void* get() const { return address_; }

private:
    void* address_;
};

bool is_writable(const void* address) {
    std::ifstream maps("/proc/self/maps");
    std::string line;
    const auto target = reinterpret_cast<std::uintptr_t>(address);
    while (std::getline(maps, line)) {
        std::istringstream fields(line);
        std::string range;
        std::string permissions;
        fields >> range >> permissions;
        assert(fields);
        const auto separator = range.find('-');
        assert(separator != std::string::npos && permissions.size() == 4);
        const auto start = std::stoull(range.substr(0, separator), nullptr, 16);
        const auto end = std::stoull(range.substr(separator + 1), nullptr, 16);
        if (target >= start && target < end) {
            return permissions[1] == 'w';
        }
    }
    assert(false);
    return false;
}

void run_case(bool alias, bool canonical, bool reject_target, bool appcompat) {
    assert(std::filesystem::create_directory(kPropertyDir));
    const auto value_path = std::string(kPropertyDir) + "/system_prop";
    const auto serial_path = std::string(kPropertyDir) + "/properties_serial";
    const auto alias_path =
        (std::filesystem::path(kPropertyDir).parent_path() / "serial-alias").string();
    create_area(value_path);
    create_area(serial_path);
    std::string error;
    assert(resetprop::set_property_in_file(value_path, property_name, "1", &error));
    if (appcompat) {
        assert(std::filesystem::create_directory(kAppcompatDir));
        create_area(std::string(kAppcompatDir) + "/properties_serial");
    }
    if (alias) {
        const auto source =
            appcompat ? std::string(kAppcompatDir) + "/properties_serial" : serial_path;
        assert(link(source.c_str(), alias_path.c_str()) == 0);
    }
    {
        const Mapping value(value_path);
        const auto* bytes = static_cast<const char*>(value.get());
        const auto* name = std::search(bytes + 128, bytes + area_size, property_name,
                                       property_name + strlen(property_name));
        assert(name != bytes + area_size);
        property = reinterpret_cast<prop_info*>(const_cast<char*>(name) - sizeof(prop_info));
        assert(std::strcmp(property->value, "1") == 0);
        const Mapping serial(alias && !appcompat ? alias_path : serial_path);
        global_serial = static_cast<std::uint32_t*>(serial.get()) + 1;
        std::unique_ptr<Mapping> extra;
        if (alias && (canonical || appcompat)) {
            extra = std::make_unique<Mapping>(appcompat ? alias_path : serial_path);
        }
        direct_updates = 0;
        rejected_mapping = reject_target ? value.get() : nullptr;
        Options options;
        options.skip_svc = true;
        assert(set_property_value(options, property_name, "0", &error));
        assert(std::strcmp(property->value, "0") == 0);
        assert(*global_serial == 1);
        assert(direct_updates == (!alias && !reject_target && !appcompat ? 1 : 0));
        assert(!is_writable(value.get()));
        assert(!is_writable(serial.get()));
        if (extra)
            assert(!is_writable(extra->get()));
        rejected_mapping = nullptr;
    }
    property = nullptr;
    global_serial = nullptr;
    if (alias)
        assert(unlink(alias_path.c_str()) == 0);
    assert(std::filesystem::remove_all(kPropertyDir) > 0);
}
}  // namespace

extern "C" const prop_info* __system_property_find(const char* name) {
    return std::strcmp(name, property_name) == 0 ? property : nullptr;
}

extern "C" int __system_property_foreach(void (*callback)(const prop_info*, void*), void* cookie) {
    callback(property, cookie);
    return 0;
}

extern "C" int __system_property_set(const char* /*name*/, const char* /*value*/) {
    assert(false);
    return -1;
}

extern "C" int property_update(prop_info* target, const char* value,
                               unsigned length) asm("__system_property_update");
extern "C" int property_update(prop_info* target, const char* value, unsigned length) {
    assert(target == property && length < sizeof(target->value));
    ++direct_updates;
    std::memcpy(target->value, value, length + 1);
    __atomic_add_fetch(global_serial, 1u, __ATOMIC_RELEASE);
    return 0;
}

extern "C" void* real_mmap(void* address, size_t length, int prot, int flags, int fd,
                           off_t offset) asm("__real_mmap");
extern "C" void* wrap_mmap(void* address, size_t length, int prot, int flags, int fd,
                           off_t offset) asm("__wrap_mmap");
extern "C" void* wrap_mmap(void* address, size_t length, int prot, int flags, int fd,
                           off_t offset) {
    if (address == rejected_mapping && (flags & MAP_FIXED) && (prot & PROT_WRITE)) {
        errno = EACCES;
        return MAP_FAILED;
    }
    return real_mmap(address, length, prot, flags, fd, offset);
}

namespace resetprop {
bool resolve_property_serial_path(const std::string& root, std::string* path,
                                  std::string* /*error*/) {
    *path = root + "/properties_serial";
    return true;
}

bool resolve_property_area_path(const std::string& root, const std::string& name, std::string* path,
                                std::string* context, std::string* /*error*/) {
    assert(name == property_name);
    *context = "system_prop";
    *path = root + "/system_prop";
    return true;
}
}  // namespace resetprop

int main(int argc, char** argv) {
    const bool alias_only = argc == 2 && std::strcmp(argv[1], "alias") == 0;
    if (alias_only) {
        run_case(true, false, false, false);
    } else {
        run_case(false, false, false, false);
        run_case(true, false, false, false);
        run_case(true, true, false, false);
        run_case(false, false, true, false);
        run_case(true, false, false, true);
    }
    std::cout << "Property updates preserve values, serials, and mapping permissions\n";
}
