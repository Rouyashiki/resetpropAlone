#include "../src/persistent_props.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <cassert>
#include <filesystem>
#include <iostream>
#include <string>

namespace {

mode_t get_file_mode(const std::filesystem::path& path) {
    struct stat st {};
    assert(stat(path.c_str(), &st) == 0);
    return st.st_mode & 0777;
}

void create_file_with_mode(const std::filesystem::path& path, mode_t mode) {
    const int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0666);
    assert(fd >= 0);
    assert(fchmod(fd, mode) == 0);
    close(fd);
    assert(get_file_mode(path) == mode);
}

void reset_dir(const std::filesystem::path& dir) {
    std::filesystem::remove_all(dir);
    assert(std::filesystem::create_directories(dir));
}

void test_proto_file_enforces_0600() {
    const std::filesystem::path dir(PERSIST_PROP_DIR);
    const std::filesystem::path proto_file = dir / "persistent_properties";
    reset_dir(dir);

    create_file_with_mode(proto_file, 0644);

    std::string error;
    assert(resetprop::set_persistent_property("persist.test.one", "v1", &error));
    assert(get_file_mode(proto_file) == 0600);

    std::string value;
    bool found = false;
    assert(resetprop::get_persistent_property("persist.test.one", &value, &found, &error));
    assert(found && value == "v1");

    assert(chmod(proto_file.c_str(), 0666) == 0);
    assert(get_file_mode(proto_file) == 0666);

    bool deleted = false;
    assert(resetprop::delete_persistent_property("persist.test.one", &deleted, &error));
    assert(deleted);
    assert(get_file_mode(proto_file) == 0600);

    assert(resetprop::get_persistent_property("persist.test.one", &value, &found, &error));
    assert(!found);
}

void test_legacy_files_enforce_0600_and_validate_names() {
    const std::filesystem::path dir(PERSIST_PROP_DIR);
    const std::filesystem::path prop_file = dir / "persist.legacy.key";
    reset_dir(dir);

    std::string error;
    assert(resetprop::set_persistent_property("persist.legacy.key", "initial", &error));
    assert(get_file_mode(prop_file) == 0600);

    assert(chmod(prop_file.c_str(), 0644) == 0);
    assert(get_file_mode(prop_file) == 0644);

    assert(resetprop::set_persistent_property("persist.legacy.key", "updated", &error));
    assert(get_file_mode(prop_file) == 0600);

    std::string value;
    bool found = false;
    assert(resetprop::get_persistent_property("persist.legacy.key", &value, &found, &error));
    assert(found && value == "updated");

    for (const char* invalid : {"", ".", "..", "persistent_properties", "../escape", "a/b", "a\\b"}) {
        error.clear();
        assert(!resetprop::set_persistent_property(invalid, "bad", &error));
        assert(!error.empty());
        bool deleted = true;
        error.clear();
        assert(!resetprop::delete_persistent_property(invalid, &deleted, &error));
        assert(!deleted && !error.empty());
    }
    assert(!std::filesystem::exists(dir / "persistent_properties"));
}

}  // namespace

int main() {
    // Match ksud module script execution where umask is 0.
    umask(0);

    test_proto_file_enforces_0600();
    test_legacy_files_enforce_0600_and_validate_names();

    std::filesystem::remove_all(PERSIST_PROP_DIR);
    std::cout << "Persistent property writes enforce mode 0600 and validate legacy names\n";
    return 0;
}
