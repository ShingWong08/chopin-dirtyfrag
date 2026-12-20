/*
 * ELF parser — maps a shared library read-only to locate a dynamic symbol's
 * file offset and find a code cave in the executable PT_LOAD segment.
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include <errno.h>
#include <fcntl.h>
#include <linux/elf.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

/* ARM64 landing-pad instructions skipped before placing a branch hook. */
#define INSN_PACIASP 0xd503233fu
#define INSN_PACIBSP 0xd503237fu
#define INSN_BTI     0xd503241fu
#define INSN_BTI_C   0xd503245fu
#define INSN_BTI_J   0xd503249fu
#define INSN_BTI_JC  0xd50324dfu
/* Maximum preamble instructions skipped (e.g. BTI c followed by PACIASP). */
#define MAX_PREAMBLE_SKIP 2
/* Width of one AArch64 instruction in bytes. */
#define ARM64_INSN_BYTES 4u

static int isRangeValid(
    size_t fileSize,
    uint64_t offset,
    uint64_t length
);
static int locateExecSegment(
    const uint8_t *fileBytes,
    size_t fileSize,
    const Elf64_Ehdr *header,
    uint64_t *segmentOffset,
    uint64_t *segmentFileSize,
    uint64_t *segmentVirtualAddr
);
static int locateDynamicSymbolSections(
    const uint8_t *fileBytes,
    size_t fileSize,
    const Elf64_Ehdr *header,
    uint64_t *stringTableOffset,
    uint64_t *symbolTableOffset,
    uint64_t *symbolTableSize
);
static int locateSymbolOffset(
    const uint8_t *fileBytes,
    size_t fileSize,
    uint64_t stringTableOffset,
    uint64_t symbolTableOffset,
    uint64_t symbolTableSize,
    uint64_t segmentVirtualAddr,
    uint64_t segmentOffset,
    const char *targetSymbolName,
    uint64_t *hookOffset
);
static int isLandingPadInstruction(
    uint32_t instruction
);
static int findCodeCave(
    const uint8_t *fileBytes,
    uint64_t segmentOffset,
    uint64_t segmentFileSize,
    uint64_t tailOffset,
    size_t shellcodeSize,
    uint64_t *caveOffset
);

/**
 * Find the file offset of a dynamic symbol and a code cave for shellcode.
 *
 * Parameters:
 *     Mandatory:
 *         - libraryPath (const char *): Path to the ELF shared library.
 *         - symbolName (const char *): Mangled name of the target symbol.
 *         - hookOffset (uint64_t *): Receives the file offset of the hook site.
 *         - payloadOffset (uint64_t *): Receives the file offset for shellcode.
 *         - firstInstruction (uint32_t *): Receives the instruction overwritten by the hook.
 *         - shellcodeSize (size_t): Size in bytes of the shellcode to place.
 * Returns:
 *     int: 0 on success, 1 on failure.
 */
int findHookTarget(
    const char *libraryPath,
    const char *symbolName,
    uint64_t *hookOffset,
    uint64_t *payloadOffset,
    uint32_t *firstInstruction,
    size_t shellcodeSize
) {
    *hookOffset = 0;
    *payloadOffset = 0;

    int elfFd = open(libraryPath, O_RDONLY);
    if (elfFd < 0) {
        printf("open %s failed: %s\n", libraryPath, strerror(errno));
        return 1;
    }

    struct stat fileStatus;
    if (fstat(elfFd, &fileStatus) != 0 || fileStatus.st_size < (off_t)sizeof(Elf64_Ehdr)) {
        printf("invalid ELF size: %s\n", libraryPath);
        close(elfFd);
        return 1;
    }
    size_t fileSize = (size_t)fileStatus.st_size;

    uint8_t *fileBytes = mmap(NULL, fileSize, PROT_READ, MAP_PRIVATE, elfFd, 0);
    close(elfFd);
    if (fileBytes == MAP_FAILED) {
        printf("mmap %s failed: %s\n", libraryPath, strerror(errno));
        return 1;
    }

    int result = 1;
    const Elf64_Ehdr *header = (const Elf64_Ehdr *)fileBytes;
    if (memcmp(header->e_ident, "\x7f" "ELF", 4) != 0) {
        printf("invalid ELF: %s\n", libraryPath);
        goto cleanup;
    }

    uint64_t execOffset = 0;
    uint64_t execFileSize = 0;
    uint64_t execVirtualAddr = 0;
    if (locateExecSegment(fileBytes, fileSize, header,
                          &execOffset, &execFileSize, &execVirtualAddr) != 0) {
        printf("no executable PT_LOAD segment in %s\n", libraryPath);
        goto cleanup;
    }

    uint64_t dynStrOffset = 0;
    uint64_t dynSymOffset = 0;
    uint64_t dynSymSize = 0;
    if (locateDynamicSymbolSections(fileBytes, fileSize, header,
                                    &dynStrOffset, &dynSymOffset, &dynSymSize) != 0) {
        printf(".dynstr or .dynsym not found in %s\n", libraryPath);
        goto cleanup;
    }

    if (locateSymbolOffset(fileBytes, fileSize, dynStrOffset, dynSymOffset, dynSymSize,
                           execVirtualAddr, execOffset, symbolName, hookOffset) != 0) {
        printf("symbol %s not found in %s\n", symbolName, libraryPath);
        goto cleanup;
    }

    if (!isRangeValid(fileSize, *hookOffset, ARM64_INSN_BYTES)) {
        printf("hook offset out of bounds in %s\n", libraryPath);
        goto cleanup;
    }
    memcpy(firstInstruction, fileBytes + *hookOffset, sizeof(*firstInstruction));

    for (int skipCount = 0; skipCount < MAX_PREAMBLE_SKIP; skipCount++) {
        if (!isLandingPadInstruction(*firstInstruction)) {
            break;
        }
        *hookOffset += ARM64_INSN_BYTES;
        if (!isRangeValid(fileSize, *hookOffset, ARM64_INSN_BYTES)) {
            printf("hook preamble offset out of bounds in %s\n", libraryPath);
            goto cleanup;
        }
        memcpy(firstInstruction, fileBytes + *hookOffset, sizeof(*firstInstruction));
    }

    uint64_t tailOffset = execOffset + execFileSize;
    if (findCodeCave(fileBytes, execOffset, execFileSize,
                     tailOffset, shellcodeSize, payloadOffset) != 0) {
        goto cleanup;
    }

    result = 0;

cleanup:
    munmap(fileBytes, fileSize);

    return result;
}

/**
 * Verify that [offset, offset + length) fits inside fileSize without overflow.
 *
 * Parameters:
 *     Mandatory:
 *         - fileSize (size_t): Total mapped file length in bytes.
 *         - offset (uint64_t): Starting byte offset.
 *         - length (uint64_t): Number of bytes required.
 * Returns:
 *     int: 1 if valid, 0 if out of range.
 */
static int isRangeValid(
    size_t fileSize,
    uint64_t offset,
    uint64_t length
) {
    if (offset > fileSize) {
        return 0;
    }
    if (length > fileSize - offset) {
        return 0;
    }

    return 1;
}

/**
 * Locate the first executable PT_LOAD program header.
 *
 * Parameters:
 *     Mandatory:
 *         - fileBytes (const uint8_t *): Mapped ELF file contents.
 *         - fileSize (size_t): Total mapped file length.
 *         - header (const Elf64_Ehdr *): Parsed ELF header.
 *         - segmentOffset (uint64_t *): Receives segment file offset.
 *         - segmentFileSize (uint64_t *): Receives segment file size.
 *         - segmentVirtualAddr (uint64_t *): Receives segment virtual address.
 * Returns:
 *     int: 0 when found, 1 otherwise.
 */
static int locateExecSegment(
    const uint8_t *fileBytes,
    size_t fileSize,
    const Elf64_Ehdr *header,
    uint64_t *segmentOffset,
    uint64_t *segmentFileSize,
    uint64_t *segmentVirtualAddr
) {
    for (uint16_t headerIndex = 0; headerIndex < header->e_phnum; headerIndex++) {
        uint64_t entryOffset = header->e_phoff + (uint64_t)headerIndex * sizeof(Elf64_Phdr);
        if (!isRangeValid(fileSize, entryOffset, sizeof(Elf64_Phdr))) {
            return 1;
        }
        Elf64_Phdr programHeader;
        memcpy(&programHeader, fileBytes + entryOffset, sizeof(programHeader));
        if (programHeader.p_type == PT_LOAD && (programHeader.p_flags & PF_X) != 0) {
            if (!isRangeValid(fileSize, programHeader.p_offset, programHeader.p_filesz)) {
                return 1;
            }
            *segmentOffset = programHeader.p_offset;
            *segmentFileSize = programHeader.p_filesz;
            *segmentVirtualAddr = programHeader.p_vaddr;
            return 0;
        }
    }

    return 1;
}

/**
 * Find the file offsets of .dynstr and .dynsym sections.
 *
 * Parameters:
 *     Mandatory:
 *         - fileBytes (const uint8_t *): Mapped ELF file contents.
 *         - fileSize (size_t): Total mapped file length.
 *         - header (const Elf64_Ehdr *): Parsed ELF header.
 *         - stringTableOffset (uint64_t *): Receives .dynstr file offset.
 *         - symbolTableOffset (uint64_t *): Receives .dynsym file offset.
 *         - symbolTableSize (uint64_t *): Receives .dynsym byte size.
 * Returns:
 *     int: 0 when both sections are found, 1 otherwise.
 */
static int locateDynamicSymbolSections(
    const uint8_t *fileBytes,
    size_t fileSize,
    const Elf64_Ehdr *header,
    uint64_t *stringTableOffset,
    uint64_t *symbolTableOffset,
    uint64_t *symbolTableSize
) {
    uint64_t strtabHeaderOffset =
        header->e_shoff + (uint64_t)header->e_shstrndx * sizeof(Elf64_Shdr);
    if (!isRangeValid(fileSize, strtabHeaderOffset, sizeof(Elf64_Shdr))) {
        return 1;
    }

    Elf64_Shdr stringTableHeader;
    memcpy(&stringTableHeader, fileBytes + strtabHeaderOffset, sizeof(stringTableHeader));
    if (!isRangeValid(fileSize, stringTableHeader.sh_offset, stringTableHeader.sh_size)) {
        return 1;
    }

    for (uint16_t sectionIndex = 0; sectionIndex < header->e_shnum; sectionIndex++) {
        uint64_t entryOffset = header->e_shoff + (uint64_t)sectionIndex * sizeof(Elf64_Shdr);
        if (!isRangeValid(fileSize, entryOffset, sizeof(Elf64_Shdr))) {
            return 1;
        }
        Elf64_Shdr sectionHeader;
        memcpy(&sectionHeader, fileBytes + entryOffset, sizeof(sectionHeader));
        if (sectionHeader.sh_name >= stringTableHeader.sh_size) {
            continue;
        }

        const char *sectionName =
            (const char *)(fileBytes + stringTableHeader.sh_offset + sectionHeader.sh_name);
        size_t maxNameLength = (size_t)(stringTableHeader.sh_size - sectionHeader.sh_name);
        if (strnlen(sectionName, maxNameLength) == maxNameLength) {
            continue;
        }

        if (strcmp(sectionName, ".dynstr") == 0) {
            *stringTableOffset = sectionHeader.sh_offset;
        } else if (strcmp(sectionName, ".dynsym") == 0) {
            *symbolTableOffset = sectionHeader.sh_offset;
            *symbolTableSize = sectionHeader.sh_size;
        }
    }

    if (*stringTableOffset == 0 || *symbolTableOffset == 0) {
        return 1;
    }
    if (!isRangeValid(fileSize, *symbolTableOffset, *symbolTableSize)) {
        return 1;
    }

    return 0;
}

/**
 * Search .dynsym for targetSymbolName and convert its virtual address to a file offset.
 *
 * Parameters:
 *     Mandatory:
 *         - fileBytes (const uint8_t *): Mapped ELF file contents.
 *         - fileSize (size_t): Total mapped file length.
 *         - stringTableOffset (uint64_t): File offset of .dynstr.
 *         - symbolTableOffset (uint64_t): File offset of .dynsym.
 *         - symbolTableSize (uint64_t): Size in bytes of .dynsym.
 *         - segmentVirtualAddr (uint64_t): Base virtual address of the executable segment.
 *         - segmentOffset (uint64_t): Base file offset of the executable segment.
 *         - targetSymbolName (const char *): Mangled symbol name to match.
 *         - hookOffset (uint64_t *): Receives the file offset of the symbol.
 * Returns:
 *     int: 0 when found, 1 otherwise.
 */
static int locateSymbolOffset(
    const uint8_t *fileBytes,
    size_t fileSize,
    uint64_t stringTableOffset,
    uint64_t symbolTableOffset,
    uint64_t symbolTableSize,
    uint64_t segmentVirtualAddr,
    uint64_t segmentOffset,
    const char *targetSymbolName,
    uint64_t *hookOffset
) {
    size_t symbolCount = (size_t)(symbolTableSize / sizeof(Elf64_Sym));
    for (size_t symbolIndex = 0; symbolIndex < symbolCount; symbolIndex++) {
        uint64_t entryOffset = symbolTableOffset + (uint64_t)symbolIndex * sizeof(Elf64_Sym);
        Elf64_Sym symbol;
        memcpy(&symbol, fileBytes + entryOffset, sizeof(symbol));

        uint64_t nameOffset = stringTableOffset + symbol.st_name;
        if (nameOffset >= fileSize) {
            continue;
        }
        const char *candidateName = (const char *)(fileBytes + nameOffset);
        size_t maxNameLength = fileSize - (size_t)nameOffset;
        if (strnlen(candidateName, maxNameLength) == maxNameLength) {
            continue;
        }

        if (strcmp(candidateName, targetSymbolName) == 0) {
            *hookOffset = symbol.st_value - segmentVirtualAddr + segmentOffset;
            return 0;
        }
    }

    return 1;
}

/**
 * Report whether an AArch64 instruction is a BTI or PAC landing pad to skip.
 *
 * Parameters:
 *     Mandatory:
 *         - instruction (uint32_t): Raw 32-bit instruction word.
 * Returns:
 *     int: 1 for a landing-pad preamble instruction, 0 otherwise.
 */
static int isLandingPadInstruction(
    uint32_t instruction
) {
    switch (instruction) {
    case INSN_PACIASP:
    case INSN_PACIBSP:
    case INSN_BTI:
    case INSN_BTI_C:
    case INSN_BTI_J:
    case INSN_BTI_JC:
        return 1;
    default:
        return 0;
    }
}

/**
 * Choose a code cave: prefer tail-page slack after the executable segment,
 * otherwise scan the executable segment for the first zero run large enough.
 *
 * Parameters:
 *     Mandatory:
 *         - fileBytes (const uint8_t *): Mapped ELF file contents.
 *         - segmentOffset (uint64_t): Start offset of the executable segment.
 *         - segmentFileSize (uint64_t): Length of the executable segment.
 *         - tailOffset (uint64_t): First byte past the executable segment.
 *         - shellcodeSize (size_t): Required cave size in bytes.
 *         - caveOffset (uint64_t *): Receives the selected cave file offset.
 * Returns:
 *     int: 0 when a suitable cave is found, 1 otherwise.
 */
static int findCodeCave(
    const uint8_t *fileBytes,
    uint64_t segmentOffset,
    uint64_t segmentFileSize,
    uint64_t tailOffset,
    size_t shellcodeSize,
    uint64_t *caveOffset
) {
    long pageSize = sysconf(_SC_PAGESIZE);
    uint64_t pageRemainder = tailOffset & ((uint64_t)pageSize - 1);
    uint64_t slack = 0;
    if (pageRemainder != 0) {
        slack = (uint64_t)pageSize - pageRemainder;
    }

    if (shellcodeSize <= slack) {
        *caveOffset = tailOffset;
        return 0;
    }

    printf("shellcode (%zu) exceeds tail-page slack (%llu bytes)\n",
           shellcodeSize, (unsigned long long)slack);

    uint64_t runStart = 0;
    uint64_t runLength = 0;
    uint64_t maxRunLength = 0;
    const uint8_t *segmentBytes = fileBytes + segmentOffset;

    for (uint64_t offsetInSegment = 0; offsetInSegment < segmentFileSize; offsetInSegment++) {
        if (segmentBytes[offsetInSegment] == 0) {
            if (runLength == 0) {
                runStart = segmentOffset + offsetInSegment;
            }
            runLength++;
            if (runLength >= shellcodeSize) {
                *caveOffset = runStart;
                return 0;
            }
            if (runLength > maxRunLength) {
                maxRunLength = runLength;
            }
        } else {
            runLength = 0;
        }
    }

    printf("no code cave large enough (need %zu, largest %llu)\n",
           shellcodeSize, (unsigned long long)maxRunLength);

    return 1;
}
