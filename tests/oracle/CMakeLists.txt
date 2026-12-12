cmake_minimum_required(VERSION 3.22)
project(seal_oracle CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

set(SEAL_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(SEAL_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(SEAL_BUILD_DEPS OFF CACHE BOOL "" FORCE)
set(SEAL_USE_MSGSL OFF CACHE BOOL "" FORCE)
set(SEAL_USE_ZLIB OFF CACHE BOOL "" FORCE)
set(SEAL_USE_ZSTD OFF CACHE BOOL "" FORCE)
set(SEAL_USE_INTEL_HEXL OFF CACHE BOOL "" FORCE)

if(NOT SEAL_ROOT)
    message(FATAL_ERROR "SEAL_ROOT must point to the Microsoft SEAL 4.7.3 source tree")
endif()

add_subdirectory(${SEAL_ROOT} seal_build)
add_executable(seal_oracle oracle.cpp)
target_include_directories(seal_oracle PRIVATE ${SEAL_ROOT}/native/src)
target_link_libraries(seal_oracle PRIVATE seal)

add_executable(rnstool_oracle rnstool_oracle.cpp)
target_include_directories(rnstool_oracle PRIVATE ${SEAL_ROOT}/native/src)
target_link_libraries(rnstool_oracle PRIVATE seal)

add_executable(p2_oracle p2_oracle.cpp)
target_include_directories(p2_oracle PRIVATE ${SEAL_ROOT}/native/src)
target_link_libraries(p2_oracle PRIVATE seal)

add_executable(p3_oracle p3_oracle.cpp)
target_include_directories(p3_oracle PRIVATE ${SEAL_ROOT}/native/src)
target_link_libraries(p3_oracle PRIVATE seal)

if(WIN32)
    target_link_libraries(seal_oracle PRIVATE bcrypt)
    target_link_libraries(rnstool_oracle PRIVATE bcrypt)
    target_link_libraries(p2_oracle PRIVATE bcrypt)
    target_link_libraries(p3_oracle PRIVATE bcrypt)
endif()
