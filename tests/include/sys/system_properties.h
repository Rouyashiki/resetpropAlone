#pragma once

#include <cstdint>

struct prop_info;
extern "C" {
const prop_info* __system_property_find(const char* name);
int __system_property_foreach(void (*callback)(const prop_info*, void*), void* cookie);
void __system_property_read_callback(const prop_info* property,
                                     void (*callback)(void*, const char*, const char*,
                                                      std::uint32_t),
                                     void* cookie);
int __system_property_set(const char* name, const char* value);
}
