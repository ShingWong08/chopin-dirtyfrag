cmake_minimum_required(VERSION 3.22)
project(dirtyfrag)
enable_language(ASM)

set(JNI_DIR ${CMAKE_CURRENT_SOURCE_DIR})

set(CMAKE_ASM_FLAGS "${CMAKE_ASM_FLAGS} -I${JNI_DIR}")
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -I${JNI_DIR} -Wall -Wextra -fno-stack-protector -fomit-frame-pointer")

# Splicehelper: freestanding static binary, no libc, no dynamic linker.
set(SPLICEHELPER "${JNI_DIR}/splicehelper")
add_custom_command(
    OUTPUT "${SPLICEHELPER}"
    COMMAND "${CMAKE_C_COMPILER}"
            --target=${CMAKE_C_COMPILER_TARGET}
            --sysroot=${CMAKE_SYSROOT}
            "${JNI_DIR}/splicehelper.c"
            -o "${SPLICEHELPER}"
            -nodefaultlibs -nostartfiles -ffreestanding -static
    COMMAND "${CMAKE_STRIP}" "${SPLICEHELPER}"
    DEPENDS "${JNI_DIR}/splicehelper.c"
    COMMENT "Building splicehelper (freestanding)"
)
add_custom_target(splicehelperBin DEPENDS "${SPLICEHELPER}")

# Single .ko for POCO X3 GT kernel 4.14.186 mt6893.
set(KO_FILES "${JNI_DIR}/ko/dfroot-chopin.ko")

# Main exploit binary — AGP only packages lib*.so.
add_executable(dirtyfrag exp.c libcxx.S elf_parser.c)
add_dependencies(dirtyfrag splicehelperBin)
set_target_properties(dirtyfrag PROPERTIES
    PREFIX "lib"
    SUFFIX ".so"
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_LIBRARY_OUTPUT_DIRECTORY}")

set_source_files_properties(exp.c PROPERTIES
    OBJECT_DEPENDS "${KO_FILES};${SPLICEHELPER}")

target_link_libraries(dirtyfrag log)
target_link_options(dirtyfrag PRIVATE -Wl,-z,max-page-size=16384)

# Bootstrap binary — runs in init context after SELinux is disabled.
add_executable(bootstrap bootstrap.c)
set_target_properties(bootstrap PROPERTIES
    PREFIX "lib"
    SUFFIX ".so"
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_LIBRARY_OUTPUT_DIRECTORY}")
target_link_options(bootstrap PRIVATE -Wl,-z,max-page-size=16384)

# Temporary root broker and its app-facing su client.
add_executable(rootd rootd.c)
set_target_properties(rootd PROPERTIES
    PREFIX "lib"
    SUFFIX ".so"
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_LIBRARY_OUTPUT_DIRECTORY}")
target_link_options(rootd PRIVATE -Wl,-z,max-page-size=16384)

add_executable(su su.c)
set_target_properties(su PROPERTIES
    PREFIX "lib"
    SUFFIX ".so"
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_LIBRARY_OUTPUT_DIRECTORY}")
target_link_options(su PRIVATE -Wl,-z,max-page-size=16384)
