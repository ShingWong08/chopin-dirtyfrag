cmake_minimum_required(VERSION 3.22)
project(dirtyfrag)
enable_language(ASM)

set(JNI_DIR ${CMAKE_CURRENT_SOURCE_DIR})

set(CMAKE_ASM_FLAGS "${CMAKE_ASM_FLAGS} -I${JNI_DIR}")
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -I${JNI_DIR} -Wall -Wextra -fno-stack-protector -fomit-frame-pointer")

function(add_dirtyfrag_binary TARGET_NAME)
    add_executable(${TARGET_NAME} ${ARGN})
    set_target_properties(${TARGET_NAME} PROPERTIES
        PREFIX "lib"
        SUFFIX ".so"
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_LIBRARY_OUTPUT_DIRECTORY}")
    target_link_options(${TARGET_NAME} PRIVATE -Wl,-z,max-page-size=16384)
endfunction()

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
add_dirtyfrag_binary(dirtyfrag
    exp.c
    libcxx.S
    exploit/elf_symbols.c
    exploit/elf_cave.c
)
add_dependencies(dirtyfrag splicehelperBin)
set_source_files_properties(exp.c PROPERTIES
    OBJECT_DEPENDS "${KO_FILES};${SPLICEHELPER}")
target_link_libraries(dirtyfrag log)

# Bootstrap binary — runs in init context after SELinux is disabled.
add_dirtyfrag_binary(bootstrap
    bootstrap/main.c
    bootstrap/prefs.c
    bootstrap/proc_utils.c
    bootstrap/system_prep.c
)

# Temporary root broker and its app-facing su client.
add_dirtyfrag_binary(rootd
    rootd/main.c
    rootd/daemon_log.c
    rootd/auth.c
    rootd/overlay.c
    rootd/shell_session.c
    common/su_protocol.c
)

add_dirtyfrag_binary(su
    su/main.c
    su/cli.c
    su/relay.c
    common/su_protocol.c
)
