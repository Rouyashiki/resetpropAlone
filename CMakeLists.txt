cmake_minimum_required(VERSION 3.14)
project(resetpropAlone LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_executable(resetprop
  src/main.cpp
  src/persistent_props.cpp
  src/prop_area.cpp
  src/property_contexts.cpp
)
target_compile_definitions(resetprop PRIVATE RESETPROP_STANDALONE=1)
if(CMAKE_SYSTEM_NAME STREQUAL "Android")
  target_link_libraries(resetprop PRIVATE log)
endif()
install(TARGETS resetprop DESTINATION bin)

include(CTest)
if(BUILD_TESTING AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
  add_executable(resetprop_write_access_test
    tests/write_access_test.cpp
    src/prop_area.cpp
    src/persistent_props.cpp
  )
  target_include_directories(resetprop_write_access_test PRIVATE tests/include)
  target_compile_definitions(resetprop_write_access_test PRIVATE
    __ANDROID__=1 __ANDROID_API__=31
    PROP_DIRNAME="${CMAKE_CURRENT_BINARY_DIR}/properties"
  )
  target_compile_options(resetprop_write_access_test PRIVATE
    -UNDEBUG -ffunction-sections -fdata-sections)
  target_link_options(resetprop_write_access_test PRIVATE -Wl,--gc-sections
    -Wl,--export-dynamic-symbol=__system_property_update -Wl,--wrap=mmap)
  target_link_libraries(resetprop_write_access_test PRIVATE ${CMAKE_DL_LIBS})
  add_test(NAME resetprop_write_access COMMAND resetprop_write_access_test)

  add_executable(resetprop_persistent_props_test
    tests/persistent_props_test.cpp
    src/persistent_props.cpp
  )
  target_compile_definitions(resetprop_persistent_props_test PRIVATE
    PERSIST_PROP_DIR="${CMAKE_CURRENT_BINARY_DIR}/persist_props"
  )
  target_compile_options(resetprop_persistent_props_test PRIVATE -UNDEBUG)
  add_test(NAME resetprop_persistent_props COMMAND resetprop_persistent_props_test)
endif()
