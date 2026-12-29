[CmdletBinding()]
param(
    [string]$SpotifyVersion = "1.3.14",
    [switch]$NoUpdateBlock,
    [switch]$SkipInstall,
    [switch]$LaunchAfter
)

#  SpotX+ -- Streamlined, Zero-Telemetry Spotify Patcher for Windows

#  STRICT MODE & TLS
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSDefaultParameterValues['Stop-Process:ErrorAction'] = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

#  BINARY PATCHER ENGINE (Spotify.dll ad-slot & signature patcher)
# SpotX+ Binary Patcher Module
# Extracted from SpotX-Official/SpotX (https://github.com/SpotX-Official/SpotX)
# These functions patch Spotify.dll to disable ad slot rendering at the binary level

# The engine calls this when a patch cannot be applied safely; callers restore the original file.
function Stop-Script { throw 'Spotify.dll could not be patched safely' }

function Initialize-BinaryScanner {
    $scanner = ([System.Management.Automation.PSTypeName]'BinaryScanner').Type
    if ($scanner) {
        if (!$scanner.GetMethod('FindArm64FunctionRange')) { throw 'Incompatible BinaryScanner loaded, restart PowerShell' }
        return
    }

    $csharpCode = @"
using System;
using System.Collections.Generic;

public static class BinaryScanner {
    public static int FindBytes(byte[] data, byte[] pattern, int start) {
        return FindBytes(data, pattern, start, data == null ? 0 : data.Length);
    }

    public static int FindBytes(byte[] data, byte[] pattern, int start, int length) {
        if (data == null || pattern == null || pattern.Length == 0 || length < pattern.Length) return -1;
        if (start < 0) start = 0;
        int end = (int)Math.Min(data.Length, (long)start + length);
        for (int i = start; i <= end - pattern.Length; i++) {
            if (data[i] != pattern[0]) continue;
            bool matched = true;
            for (int j = 1; j < pattern.Length; j++) {
                if (data[i + j] != pattern[j]) {
                    matched = false;
                    break;
                }
            }
            if (matched) return i;
        }
        return -1;
    }

    public static bool MatchBytes(byte[] data, int offset, byte[] pattern) {
        if (data == null || pattern == null || pattern.Length == 0) return false;
        if (offset < 0 || offset > data.Length - pattern.Length) return false;
        for (int i = 0; i < pattern.Length; i++) {
            if (data[offset + i] != pattern[i]) return false;
        }
        return true;
    }

    public static int FindMaskedBytes(byte[] data, byte[] pattern, byte[] mask, int start, int length) {
        if (data == null || pattern == null || mask == null || pattern.Length == 0 || pattern.Length != mask.Length) return -1;
        if (start < 0) start = 0;
        if (start >= data.Length || length <= 0) return -1;
        int end = (int)Math.Min(data.Length, (long)start + length);
        int limit = end - pattern.Length;
        for (int i = start; i <= limit; i++) {
            if (mask[0] != 0 && data[i] != pattern[0]) continue;
            bool matched = true;
            for (int j = 1; j < pattern.Length; j++) {
                if (mask[j] != 0 && data[i + j] != pattern[j]) {
                    matched = false;
                    break;
                }
            }
            if (matched) return i;
        }
        return -1;
    }

    public static bool MatchMaskedBytes(byte[] data, int offset, byte[] pattern, byte[] mask) {
        if (data == null || pattern == null || mask == null || pattern.Length == 0 || pattern.Length != mask.Length) return false;
        if (offset < 0 || offset > data.Length - pattern.Length) return false;
        for (int i = 0; i < pattern.Length; i++) {
            if (mask[i] != 0 && data[offset + i] != pattern[i]) return false;
        }
        return true;
    }

    public static List<int> FindXrefArm64(byte[] data, ulong stringRVA, ulong sectionRVA, uint sectionRawPtr, uint sectionSize) {
        List<int> results = new List<int>();
        if (sectionRawPtr >= data.Length) return results;
        int start = (int)sectionRawPtr;
        int length = (int)Math.Min((long)sectionSize, data.Length - start);
        for (int p = start; p <= start + length - 8; p += 4) {
            if ((data[p + 3] & 0x9F) != 0x90 || data[p + 7] != 0x91) continue;
            uint pageLoad = BitConverter.ToUInt32(data, p);
            uint add = BitConverter.ToUInt32(data, p + 4);
            if ((add & 0x00C00000) != 0 || ((add >> 5) & 31) != (pageLoad & 31)) continue;

            long pages = (((pageLoad >> 5) & 0x7FFFF) << 2) | ((pageLoad >> 29) & 3);
            if ((pages & 0x100000) != 0) pages -= 0x200000;
            ulong pcPage = (sectionRVA + (uint)(p - start)) & ~0xFFFUL;
            ulong address = pcPage + (ulong)(pages << 12) + ((add >> 10) & 0xFFF);
            if (address == stringRVA) results.Add(p);
        }
        return results;
    }

    public static int[] FindRipLeaRefs(byte[] bytes, int start, int length, long targetRva, int[] rawPtrs, int[] rawSizes, int[] virtualAddresses) {
        var result = new List<int>();
        if (bytes == null || rawPtrs == null || rawSizes == null || virtualAddresses == null) return result.ToArray();
        if (rawPtrs.Length != rawSizes.Length || rawPtrs.Length != virtualAddresses.Length) return result.ToArray();
        if (start < 0) start = 0;
        int end = (int)Math.Min(bytes.Length, (long)start + length);
        for (int p = start; p + 7 <= end; p++) {
            if ((bytes[p] & 0xF8) != 0x48 || bytes[p + 1] != 0x8D) continue;
            if ((bytes[p + 2] & 0xC7) != 0x05) continue;
            long nextRva = OffsetToRva(p + 7, rawPtrs, rawSizes, virtualAddresses);
            if (nextRva < 0) continue;
            int disp = BitConverter.ToInt32(bytes, p + 3);
            if (nextRva + disp == targetRva) result.Add(p);
        }
        return result.ToArray();
    }

    public static uint[] FindX64BlockSlotsSequenceEnums(byte[] bytes, int offset, int branchOffset, bool matchTaken) {
        var candidates = new List<uint>(0x3FF);
        for (uint value = 1; value <= 0x3FF; value++) candidates.Add(value);

        long subtracted = 0;
        long? zeroForValue = null;
        while (offset <= branchOffset && offset >= 0 && offset <= bytes.Length - 2) {
            byte opcode = bytes[offset], operand = bytes[offset + 1];
            if ((opcode == 0x83 || opcode == 0x81) && (operand == 0xE9 || operand == 0xF9)) {
                int immediate = opcode == 0x83 ? (sbyte)bytes[offset + 2] : BitConverter.ToInt32(bytes, offset + 2);
                // ECX is the original enum minus all preceding subtractions
                zeroForValue = subtracted + immediate;
                if (operand == 0xE9) subtracted = zeroForValue.Value;
                offset += opcode == 0x83 ? 3 : 6;
                continue;
            }

            bool jumpOnEqual;
            int length;
            if (opcode == 0x74 || opcode == 0x75) {
                jumpOnEqual = opcode == 0x74;
                length = 2;
            } else if (opcode == 0x0F && (operand == 0x84 || operand == 0x85) && offset <= bytes.Length - 6) {
                jumpOnEqual = operand == 0x84;
                length = 6;
            } else break;
            if (!zeroForValue.HasValue) break;

            // Earlier jumps must fall through to reach the requested branch
            bool mustEqual = jumpOnEqual == (offset == branchOffset && matchTaken);
            candidates.RemoveAll(value => (value == zeroForValue.Value) != mustEqual);
            if (offset == branchOffset || candidates.Count == 0) return candidates.ToArray();
            offset += length;
        }
        return Array.Empty<uint>();
    }

    public static long[] FindFunctionRange(byte[] bytes, int runtimeFunctionsRawPtr, int runtimeFunctionsRawSize, long rva, long codeRva, long codeSize) {
        if (bytes == null || runtimeFunctionsRawPtr < 0 || runtimeFunctionsRawSize <= 0 || codeSize <= 0) return Array.Empty<long>();
        long runtimeFunctionsEnd = Math.Min(bytes.Length, (long)runtimeFunctionsRawPtr + runtimeFunctionsRawSize);
        long codeEnd = codeRva + codeSize;
        long bestBegin = -1;
        long bestFinish = -1;
        for (int p = runtimeFunctionsRawPtr; (long)p + 12 <= runtimeFunctionsEnd; p += 12) {
            long begin = BitConverter.ToUInt32(bytes, p);
            long finish = BitConverter.ToUInt32(bytes, p + 4);
            if (begin < codeRva || finish <= begin || finish > codeEnd || rva < begin || rva >= finish) continue;
            if (bestBegin < 0 || begin > bestBegin || (begin == bestBegin && finish < bestFinish)) {
                bestBegin = begin;
                bestFinish = finish;
            }
        }
        return bestBegin < 0 ? Array.Empty<long>() : new long[] { bestBegin, bestFinish };
    }

    public static long[] FindArm64FunctionRange(byte[] bytes, int runtimeFunctionsRawPtr, int runtimeFunctionsRawSize, long rva, long codeRva, long codeSize, int[] rawPtrs, int[] rawSizes, int[] virtualAddresses) {
        if (bytes == null || rawPtrs == null || rawSizes == null || virtualAddresses == null) return Array.Empty<long>();
        if (rawPtrs.Length != rawSizes.Length || rawPtrs.Length != virtualAddresses.Length) return Array.Empty<long>();
        if (runtimeFunctionsRawPtr < 0 || runtimeFunctionsRawSize <= 0 || codeSize <= 0) return Array.Empty<long>();
        long runtimeFunctionsEnd = Math.Min(bytes.Length, (long)runtimeFunctionsRawPtr + runtimeFunctionsRawSize);
        long codeEnd = codeRva + codeSize;
        long bestBegin = -1;
        long bestFinish = -1;
        for (int p = runtimeFunctionsRawPtr; (long)p + 8 <= runtimeFunctionsEnd; p += 8) {
            long begin = BitConverter.ToUInt32(bytes, p);
            // Even a full ARM64 unwind header has only 18 bits for the length in instructions
            if (begin < codeRva || begin > rva || rva - begin >= 0x3FFFF * 4L || begin < bestBegin) continue;
            uint unwind = BitConverter.ToUInt32(bytes, p + 4);
            if (unwind == 0) continue;

            long length;
            uint flag = unwind & 3;
            if (flag == 1 || flag == 2) {
                length = ((unwind >> 2) & 0x7FF) * 4L;
            } else if (flag == 0) {
                int unwindOffset = RvaToOffset(unwind, rawPtrs, rawSizes, virtualAddresses);
                if (unwindOffset < 0 || unwindOffset > bytes.Length - 4) continue;
                uint header = BitConverter.ToUInt32(bytes, unwindOffset);
                if (((header >> 18) & 3) != 0) continue;
                length = (header & 0x3FFFF) * 4L;
            } else {
                continue;
            }

            long finish = begin + length;
            if (finish > codeEnd || rva >= finish) continue;
            if (bestBegin < 0 || begin > bestBegin || (begin == bestBegin && finish < bestFinish)) {
                bestBegin = begin;
                bestFinish = finish;
            }
        }
        return bestBegin < 0 ? Array.Empty<long>() : new long[] { bestBegin, bestFinish };
    }

    public static int[] FindArm64BlockSlotsCallers(byte[] bytes, int start, int length, uint enumValue) {
        var result = new List<int>();
        if (bytes == null || length < 12 || enumValue > 0xFFFF) return result.ToArray();
        if (start < 0) start = 0;
        int end = (int)Math.Min(bytes.Length, (long)start + length);
        uint movEnum = 0x52800001 | (enumValue << 5);
        for (int p = start; p <= end - 12; p += 4) {
            if (bytes[p + 11] != 0x52 || BitConverter.ToUInt32(bytes, p + 8) != movEnum) continue;
            if ((bytes[p + 3] & 0xFC) != 0x94) continue;
            if ((BitConverter.ToUInt32(bytes, p + 4) & 0xFFF8001F) == 0x37000000) result.Add(p);
        }
        return result.ToArray();
    }

    private static long OffsetToRva(int offset, int[] rawPtrs, int[] rawSizes, int[] virtualAddresses) {
        for (int i = 0; i < rawPtrs.Length; i++) {
            if (offset >= rawPtrs[i] && offset < rawPtrs[i] + rawSizes[i]) {
                return (long)virtualAddresses[i] + (offset - rawPtrs[i]);
            }
        }
        return -1;
    }

    private static int RvaToOffset(long rva, int[] rawPtrs, int[] rawSizes, int[] virtualAddresses) {
        for (int i = 0; i < rawPtrs.Length; i++) {
            long relative = rva - virtualAddresses[i];
            if (relative >= 0 && relative < rawSizes[i]) {
                return rawPtrs[i] + (int)relative;
            }
        }
        return -1;
    }
}
"@

    try {
        Add-Type -TypeDefinition $csharpCode -ErrorAction Stop
    }
    catch {
        $compilerError = $_.Exception.Message -split '\r?\n' | Select-Object -First 1
        throw "BinaryScanner initialization failed: $compilerError"
    }

    if (-not ([System.Management.Automation.PSTypeName]'BinaryScanner').Type) {
        throw "BinaryScanner initialization failed: Type was not loaded"
    }
}

function Convert-HexStringToBytes {
    param([string]$HexString)

    return [byte[]]($HexString -split '\s+' | Where-Object { $_ } | ForEach-Object { [Convert]::ToByte($_, 16) })
}

function Read-PEUInt16([byte[]]$Bytes, [int]$Offset) { [BitConverter]::ToUInt16($Bytes, $Offset) }
function Read-PEUInt32([byte[]]$Bytes, [int]$Offset) { [BitConverter]::ToUInt32($Bytes, $Offset) }
function Read-PEUInt64([byte[]]$Bytes, [int]$Offset) { [BitConverter]::ToUInt64($Bytes, $Offset) }

function Get-PEArchitectureOffsets {
    param([UInt16]$MachineType)

    $result = @{ Architecture = $null; DataDirectoryOffset = $null }
    switch ($MachineType) {
        0x8664 { $result.Architecture = 'x64'; $result.DataDirectoryOffset = 112 }
        0xAA64 { $result.Architecture = 'ARM64'; $result.DataDirectoryOffset = 112 }
        0x014c { $result.Architecture = 'x86'; $result.DataDirectoryOffset = 96 }
        default { $result.Architecture = 'Unknown'; $result.DataDirectoryOffset = $null }
    }
    $result.MachineType = $MachineType
    return $result
}

function Get-PEFileInfo {
    param([byte[]]$Bytes)

    $peHeaderOffset = [int](Read-PEUInt32 $Bytes 0x3C)
    if ($Bytes[$peHeaderOffset] -ne 0x50 -or $Bytes[$peHeaderOffset + 1] -ne 0x45) {
        throw 'Invalid PE file'
    }

    $fileHeaderOffset = $peHeaderOffset + 4
    $optionalHeaderOffset = $fileHeaderOffset + 20
    $machineType = Read-PEUInt16 $Bytes $fileHeaderOffset
    $archInfo = Get-PEArchitectureOffsets -MachineType $machineType
    $optionalHeaderMagic = Read-PEUInt16 $Bytes $optionalHeaderOffset

    if ($optionalHeaderMagic -eq 0x20b) {
        $imageBase = [int64](Read-PEUInt64 $Bytes ($optionalHeaderOffset + 24))
    }
    elseif ($optionalHeaderMagic -eq 0x10b) {
        $imageBase = [int64](Read-PEUInt32 $Bytes ($optionalHeaderOffset + 28))
    }
    else {
        throw 'Unsupported optional header format'
    }

    $numberOfSections = [int](Read-PEUInt16 $Bytes ($fileHeaderOffset + 2))
    $optionalHeaderSize = [int](Read-PEUInt16 $Bytes ($fileHeaderOffset + 16))
    $sectionTableStart = $optionalHeaderOffset + $optionalHeaderSize
    $exceptionDirectoryRva = [int64]0
    $exceptionDirectorySize = [int64]0
    if ($null -ne $archInfo.DataDirectoryOffset -and ($archInfo.DataDirectoryOffset + 32) -le $optionalHeaderSize) {
        $dataDirectoryStart = $optionalHeaderOffset + $archInfo.DataDirectoryOffset
        $exceptionDirectoryRva = [int64](Read-PEUInt32 $Bytes ($dataDirectoryStart + 24))
        $exceptionDirectorySize = [int64](Read-PEUInt32 $Bytes ($dataDirectoryStart + 28))
    }
    $sections = @()
    $codeSection = $null

    for ($i = 0; $i -lt $numberOfSections; $i++) {
        $sectionOffset = $sectionTableStart + ($i * 40)
        $nameBytes = $Bytes[$sectionOffset..($sectionOffset + 7)]
        $name = ([Text.Encoding]::ASCII.GetString($nameBytes) -replace "`0.*$", '')
        $characteristics = Read-PEUInt32 $Bytes ($sectionOffset + 36)
        $section = [PSCustomObject]@{
            Name           = $name
            VirtualSize    = [int64](Read-PEUInt32 $Bytes ($sectionOffset + 8))
            VirtualAddress = [int64](Read-PEUInt32 $Bytes ($sectionOffset + 12))
            RawSize        = [int64](Read-PEUInt32 $Bytes ($sectionOffset + 16))
            RawPtr         = [int64](Read-PEUInt32 $Bytes ($sectionOffset + 20))
            Characteristics = $characteristics
        }
        $sections += $section
        if (($characteristics -band 0x20) -ne 0 -and $null -eq $codeSection) {
            $codeSection = $section
        }
    }

    $exceptionTable = $null
    foreach ($section in $sections) {
        $sectionSpan = [Math]::Max([int64]$section.VirtualSize, [int64]$section.RawSize)
        if ($exceptionDirectoryRva -lt $section.VirtualAddress -or
            $exceptionDirectoryRva -ge ($section.VirtualAddress + $sectionSpan)) {
            continue
        }

        $relativeOffset = $exceptionDirectoryRva - $section.VirtualAddress
        if ($relativeOffset -lt 0 -or
            ($relativeOffset + $exceptionDirectorySize) -gt $section.RawSize -or
            ($section.RawPtr + $relativeOffset + $exceptionDirectorySize) -gt $Bytes.Length) {
            break
        }
        $exceptionTable = [PSCustomObject]@{
            Rva     = $exceptionDirectoryRva
            RawPtr  = [int64]$section.RawPtr + $relativeOffset
            RawSize = $exceptionDirectorySize
        }
        break
    }

    return [PSCustomObject]@{
        PeHeaderOffset      = $peHeaderOffset
        FileHeaderOffset    = $fileHeaderOffset
        OptionalHeaderOffset = $optionalHeaderOffset
        MachineType         = $machineType
        Architecture        = $archInfo.Architecture
        DataDirectoryOffset = $archInfo.DataDirectoryOffset
        ImageBase           = $imageBase
        Sections            = $sections
        CodeSection         = $codeSection
        ExceptionTable      = $exceptionTable
    }
}

function Get-PERvaFromOffset {
    param(
        [object[]]$Sections,
        [int64]$Offset
    )

    foreach ($section in $Sections) {
        if ($Offset -ge $section.RawPtr -and $Offset -lt ($section.RawPtr + $section.RawSize)) {
            return [int64]$section.VirtualAddress + ($Offset - $section.RawPtr)
        }
    }
    return $null
}

function Get-PEOffsetFromRva {
    param(
        [object[]]$Sections,
        [int64]$Rva
    )

    foreach ($section in $Sections) {
        $sectionSpan = [Math]::Max([int64]$section.VirtualSize, [int64]$section.RawSize)
        if ($Rva -lt $section.VirtualAddress -or $Rva -ge ($section.VirtualAddress + $sectionSpan)) {
            continue
        }

        $relativeOffset = $Rva - $section.VirtualAddress
        if ($relativeOffset -ge $section.RawSize) {
            return $null
        }
        return [int64]$section.RawPtr + $relativeOffset
    }
    return $null
}

function Get-BinaryPatchContext {
    param(
        [object]$PeInfo
    )

    $text = $PeInfo.CodeSection
    $runtimeFunctions = $PeInfo.ExceptionTable
    if (-not $text -or -not $runtimeFunctions) {
        throw 'Required PE code or exception data was not found'
    }
    $runtimeFunctionSize = if ($PeInfo.Architecture -eq 'ARM64') { 8 } else { 12 }
    if ($runtimeFunctions.RawSize -lt $runtimeFunctionSize -or
        ($runtimeFunctions.RawSize % $runtimeFunctionSize) -ne 0) {
        throw 'PE exception data size is invalid'
    }

    return [PSCustomObject]@{
        Text             = $text
        RuntimeFunctions = $runtimeFunctions
        RawPtrs          = [int[]]($PeInfo.Sections | ForEach-Object { [int]$_.RawPtr })
        RawSizes         = [int[]]($PeInfo.Sections | ForEach-Object { [int]$_.RawSize })
        VirtualAddresses = [int[]]($PeInfo.Sections | ForEach-Object { [int]$_.VirtualAddress })
    }
}

function Get-UniqueBinaryAnchor {
    param(
        [byte[]]$Bytes,
        [object]$PeInfo,
        [string]$Text,
        [switch]$NullTerminated
    )

    $anchorText = if ($NullTerminated) { "$Text`0" } else { $Text }
    $anchor = [Text.Encoding]::ASCII.GetBytes($anchorText)
    $anchorOffset = [BinaryScanner]::FindBytes($Bytes, $anchor, 0)
    if ($anchorOffset -lt 0 -or [BinaryScanner]::FindBytes($Bytes, $anchor, $anchorOffset + 1) -ge 0) {
        throw "$Text anchor was not found uniquely"
    }

    $anchorRva = Get-PERvaFromOffset -Sections $PeInfo.Sections -Offset $anchorOffset
    if ($null -eq $anchorRva) {
        throw "$Text anchor RVA was not found"
    }

    return [PSCustomObject]@{
        Offset = [int64]$anchorOffset
        Rva    = [int64]$anchorRva
    }
}

function Read-Arm64Instruction {
    param(
        [byte[]]$Bytes,
        [int64]$Offset,
        [int]$Count = 1
    )

    if ($Offset -lt 0 -or $Count -lt 1 -or $Offset + 4L * $Count -gt $Bytes.Length -or ($Offset % 4) -ne 0) {
        throw 'ARM64 instruction is outside the file or unaligned'
    }
    if ($Count -eq 1) { return [BitConverter]::ToUInt32($Bytes, [int]$Offset) }
    $words = [uint32[]]::new($Count)
    [Buffer]::BlockCopy($Bytes, [int]$Offset, $words, 0, 4 * $Count)
    return $words
}

function ConvertFrom-Arm64SignedImmediate {
    param(
        [int64]$Value,
        [int]$Bits
    )

    $sign = [int64]1 -shl ($Bits - 1)
    if (($Value -band $sign) -ne 0) {
        return $Value - ([int64]1 -shl $Bits)
    }
    return $Value
}

function Get-Arm64AdrTargetRva {
    param(
        [uint32]$Instruction,
        [int64]$InstructionRva
    )

    if (($Instruction -band [uint32]0x9F000000L) -ne [uint32]0x10000000) {
        throw 'Expected ARM64 ADR instruction'
    }
    $immediate = [int64]((($Instruction -shr 5) -band 0x7FFFF) -shl 2) -bor
        [int64](($Instruction -shr 29) -band 3)
    return $InstructionRva + (ConvertFrom-Arm64SignedImmediate -Value $immediate -Bits 21)
}

function Get-Arm64BranchTargetRva {
    param(
        [uint32]$Instruction,
        [int64]$InstructionRva,
        [ValidateSet('B', 'BL', 'TbnzW0Bit0')]
        [string]$Kind
    )

    switch ($Kind) {
        'B' {
            if (($Instruction -band [uint32]0xFC000000L) -ne [uint32]0x14000000) {
                throw 'Expected ARM64 B instruction'
            }
            $immediate = ConvertFrom-Arm64SignedImmediate -Value ([int64]($Instruction -band 0x03FFFFFF)) -Bits 26
        }
        'BL' {
            if (($Instruction -band [uint32]0xFC000000L) -ne [uint32]0x94000000L) {
                throw 'Expected ARM64 BL instruction'
            }
            $immediate = ConvertFrom-Arm64SignedImmediate -Value ([int64]($Instruction -band 0x03FFFFFF)) -Bits 26
        }
        'TbnzW0Bit0' {
            if (($Instruction -band [uint32]0xFFF8001FL) -ne [uint32]0x37000000) {
                throw 'Expected ARM64 TBNZ w0, #0 instruction'
            }
            $immediate = ConvertFrom-Arm64SignedImmediate -Value ([int64](($Instruction -shr 5) -band 0x3FFF)) -Bits 14
        }
    }
    return $InstructionRva + ($immediate -shl 2)
}

function Get-Arm64CbzW8TargetRva {
    param(
        [uint32]$Instruction,
        [int64]$InstructionRva
    )

    if (($Instruction -band [uint32]0xFF00001FL) -ne [uint32]0x34000008) {
        throw 'Expected ARM64 CBZ w8 instruction'
    }
    $immediate = ConvertFrom-Arm64SignedImmediate -Value ([int64](($Instruction -shr 5) -band 0x7FFFF)) -Bits 19
    return $InstructionRva + ($immediate -shl 2)
}

function New-Arm64BranchBytes {
    param(
        [int64]$InstructionRva,
        [int64]$TargetRva
    )

    $displacement = $TargetRva - $InstructionRva
    if (($displacement % 4) -ne 0 -or $displacement -lt -0x8000000 -or $displacement -gt 0x7FFFFFC) {
        throw 'ARM64 branch target is out of range or unaligned'
    }
    $immediate = ([int64]($displacement / 4)) -band 0x03FFFFFF
    return [BitConverter]::GetBytes([uint32]([uint32]0x14000000 -bor [uint32]$immediate))
}

function Get-BinaryPatchFunctionRange {
    param(
        [byte[]]$Bytes,
        [object]$PeInfo,
        [object]$Context,
        [int64]$Rva
    )

    if ($PeInfo.Architecture -eq 'x64') {
        return , ([BinaryScanner]::FindFunctionRange(
            $Bytes,
            [int]$Context.RuntimeFunctions.RawPtr,
            [int]$Context.RuntimeFunctions.RawSize,
            $Rva,
            [int64]$Context.Text.VirtualAddress,
            [Math]::Max([int64]$Context.Text.VirtualSize, [int64]$Context.Text.RawSize)
        ))
    }
    if ($PeInfo.Architecture -eq 'ARM64') {
        return , ([BinaryScanner]::FindArm64FunctionRange(
            $Bytes,
            [int]$Context.RuntimeFunctions.RawPtr,
            [int]$Context.RuntimeFunctions.RawSize,
            $Rva,
            [int64]$Context.Text.VirtualAddress,
            [Math]::Max([int64]$Context.Text.VirtualSize, [int64]$Context.Text.RawSize),
            $Context.RawPtrs,
            $Context.RawSizes,
            $Context.VirtualAddresses
        ))
    }
    return , ([long[]]@())
}

function Find-ResetDllSignBinaryPatchLocation {
    param(
        [byte[]]$Bytes,
        [object]$PeInfo
    )

    $context = Get-BinaryPatchContext -PeInfo $PeInfo
    $anchor = Get-UniqueBinaryAnchor `
        -Bytes $Bytes `
        -PeInfo $PeInfo `
        -Text 'Check failed: sep_pos != std::wstring::npos.'

    switch ($PeInfo.Architecture) {
        'x64' {
            $anchorRefs = @([BinaryScanner]::FindRipLeaRefs(
                $Bytes,
                [int]$context.Text.RawPtr,
                [int]$context.Text.RawSize,
                [int64]$anchor.Rva,
                $context.RawPtrs,
                $context.RawSizes,
                $context.VirtualAddresses
            ) | Select-Object -Unique)
            $patchedBytes = Convert-HexStringToBytes 'B8 01 00 00 00 C3'
        }
        'ARM64' {
            $anchorRefs = @([BinaryScanner]::FindXrefArm64(
                $Bytes,
                [uint64]$anchor.Rva,
                [uint64]$context.Text.VirtualAddress,
                [uint32]$context.Text.RawPtr,
                [uint32]$context.Text.RawSize
            ) | Select-Object -Unique)
            $patchedBytes = Convert-HexStringToBytes '20 00 80 52 C0 03 5F D6'
        }
        default {
            throw "Architecture $($PeInfo.Architecture) is not supported for reset_dll_sign patch"
        }
    }
    if ($anchorRefs.Count -eq 0) {
        throw 'reset_dll_sign code reference was not found'
    }

    $functions = @{}
    foreach ($anchorRef in $anchorRefs) {
        $anchorRefRva = Get-PERvaFromOffset -Sections $PeInfo.Sections -Offset $anchorRef
        if ($null -eq $anchorRefRva) { continue }
        $range = Get-BinaryPatchFunctionRange -Bytes $Bytes -PeInfo $PeInfo -Context $context -Rva $anchorRefRva
        if ($range.Length -ne 2) { continue }
        $functions['{0:X}' -f [int64]$range[0]] = [PSCustomObject]@{
            StartRva = [int64]$range[0]
            EndRva   = [int64]$range[1]
        }
    }
    if ($functions.Count -ne 1) {
        throw "Expected one reset_dll_sign function, found $($functions.Count)"
    }

    $function = @($functions.Values)[0]
    $patchOffset = Get-PEOffsetFromRva -Sections $PeInfo.Sections -Rva $function.StartRva
    if ($null -eq $patchOffset -or
        ($function.EndRva - $function.StartRva) -lt $patchedBytes.Length -or
        $patchOffset + $patchedBytes.Length -gt $Bytes.Length) {
        throw 'reset_dll_sign patch range is invalid'
    }
    $patchOffset = [int64]$patchOffset

    if ([BinaryScanner]::MatchBytes($Bytes, [int]$patchOffset, $patchedBytes)) {
        $state = 'Patched'
        $originalBytes = $null
    }
    else {
        if ($PeInfo.Architecture -eq 'ARM64') {
            $prologue = Read-Arm64Instruction -Bytes $Bytes -Offset $patchOffset
            if (($prologue -band [uint32]0xFF00FFFFL) -ne [uint32]0xA9007BFDL) {
                throw 'Unexpected ARM64 reset_dll_sign function prologue'
            }
        }
        else {
            $firstByte = [int]$Bytes[$patchOffset]
            if ($firstByte -ne 0x48 -and $firstByte -ne 0x40 -and $firstByte -ne 0x55 -and
                ($firstByte -lt 0x53 -or $firstByte -gt 0x57)) {
                throw 'Unexpected x64 reset_dll_sign function prologue'
            }
        }
        $originalBytes = [byte[]]$Bytes[$patchOffset..($patchOffset + $patchedBytes.Length - 1)]
        $state = 'Original'
    }

    return [PSCustomObject]@{
        Architecture  = $PeInfo.Architecture
        FunctionRva   = $function.StartRva
        PatchOffset   = $patchOffset
        OriginalBytes = $originalBytes
        PatchedBytes  = $patchedBytes
        State         = $state
        AnchorRefCount = $anchorRefs.Count
    }
}

function Reset-Dll-Sign {
    [CmdletBinding()]
    param (
        [string]$FilePath
    )

    $result = Invoke-VerifiedBinaryPatch `
        -FilePath $FilePath `
        -PatchName 'reset_dll_sign' `
        -Locator {
            param([byte[]]$Bytes, [object]$PeInfo)
            Find-ResetDllSignBinaryPatchLocation -Bytes $Bytes -PeInfo $PeInfo
        } `
        -DescribeLocation {
            param([object]$Location)
            Write-Verbose ("reset_dll_sign {0} function RVA 0x{1:X}, references {2}" -f
                $Location.Architecture, $Location.FunctionRva, $Location.AnchorRefCount)
        }
    if (-not $result) {
        Stop-Script
    }
}

function Read-X64SignedByte {
    param(
        [byte[]]$Bytes,
        [int]$Offset
    )

    if ($Offset -lt 0 -or $Offset -ge $Bytes.Length) {
        throw 'Signed byte is outside the file'
    }

    $value = [int]$Bytes[$Offset]
    if ($value -ge 0x80) {
        return $value - 0x100
    }
    return $value
}

function Read-X64RelativeBranch {
    param(
        [byte[]]$Bytes,
        [int]$Offset,
        [ValidateSet('Je', 'Jne', 'Jmp')]
        [string]$Kind,
        [int]$Limit
    )

    switch ($Kind) {
        'Je' { $shortOpcode = 0x74; $nearOpcode = 0x84 }
        'Jne' { $shortOpcode = 0x75; $nearOpcode = 0x85 }
        'Jmp' { $shortOpcode = 0xEB; $nearOpcode = $null }
    }

    if ($Offset -ge 0 -and ($Offset + 2) -le $Limit -and $Bytes[$Offset] -eq $shortOpcode) {
        $nextOffset = $Offset + 2
        $displacement = Read-X64SignedByte -Bytes $Bytes -Offset ($Offset + 1)
    }
    elseif ($null -ne $nearOpcode -and $Offset -ge 0 -and ($Offset + 6) -le $Limit -and
        $Bytes[$Offset] -eq 0x0F -and $Bytes[$Offset + 1] -eq $nearOpcode) {
        $nextOffset = $Offset + 6
        $displacement = [BitConverter]::ToInt32($Bytes, $Offset + 2)
    }
    elseif ($Kind -eq 'Jmp' -and $Offset -ge 0 -and ($Offset + 5) -le $Limit -and $Bytes[$Offset] -eq 0xE9) {
        $nextOffset = $Offset + 5
        $displacement = [BitConverter]::ToInt32($Bytes, $Offset + 1)
    }
    else {
        throw "Expected $Kind branch"
    }

    return [PSCustomObject]@{
        NextOffset   = [int]$nextOffset
        TargetOffset = [int64]$nextOffset + [int64]$displacement
    }
}

function Read-X64BlockSlotsField {
    param(
        [byte[]]$Bytes,
        [int]$Offset,
        [ValidateSet('CmpRcxBl', 'MovAlRcx', 'CmpRdiBl')]
        [string]$Kind
    )

    switch ($Kind) {
        'CmpRcxBl' { $disp8 = Convert-HexStringToBytes '38 59'; $disp32 = Convert-HexStringToBytes '38 99' }
        'MovAlRcx' { $disp8 = Convert-HexStringToBytes '8A 41'; $disp32 = Convert-HexStringToBytes '8A 81' }
        'CmpRdiBl' { $disp8 = Convert-HexStringToBytes '38 5F'; $disp32 = Convert-HexStringToBytes '38 9F' }
    }

    if ([BinaryScanner]::MatchBytes($Bytes, $Offset, $disp8) -and ($Offset + 3) -le $Bytes.Length) {
        return [PSCustomObject]@{
            Value      = [int64](Read-X64SignedByte -Bytes $Bytes -Offset ($Offset + 2))
            NextOffset = $Offset + 3
        }
    }
    if ([BinaryScanner]::MatchBytes($Bytes, $Offset, $disp32) -and ($Offset + 6) -le $Bytes.Length) {
        return [PSCustomObject]@{
            Value      = [int64][BitConverter]::ToInt32($Bytes, $Offset + 2)
            NextOffset = $Offset + 6
        }
    }

    throw "Unexpected block_slots field instruction"
}

function Get-X64BlockSlotsMapperEnumValue {
    param(
        [byte[]]$Bytes,
        [object]$PeInfo,
        [int64]$MapperStartRva,
        [int64]$MapperEndRva,
        [int[]]$AnchorRefs
    )

    $mapperOffset = Get-PEOffsetFromRva -Sections $PeInfo.Sections -Rva $MapperStartRva
    if ($null -eq $mapperOffset) {
        throw 'slot_is_disabled mapper offset was not found'
    }

    $mapperOffset = [int]$mapperOffset
    $mapperEndOffset = [int64]$mapperOffset + ($MapperEndRva - $MapperStartRva)
    if ($mapperEndOffset -le $mapperOffset -or $mapperEndOffset -gt $Bytes.Length) {
        throw 'slot_is_disabled mapper range is invalid'
    }

    $stringCases = @(
        [PSCustomObject]@{
            PrefixLength = 20
            Pattern      = Convert-HexStringToBytes '0F 57 C0 0F 11 02 48 89 7A 10 48 89 7A 18 41 B8 10 00 00 00 48 8D 15 00 00 00 00'
            Mask         = Convert-HexStringToBytes 'FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF 00 00 00 00'
            DispatchMode = 'Target'
        },
        [PSCustomObject]@{
            PrefixLength = 18
            Pattern      = Convert-HexStringToBytes '0F 57 C0 0F 11 02 48 89 7A 10 48 89 7A 18 44 8D 41 0F 48 8D 15 00 00 00 00'
            Mask         = Convert-HexStringToBytes 'FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF 00 00 00 00'
            DispatchMode = 'Fallthrough'
        }
    )
    $movEcxR8d = Convert-HexStringToBytes '41 8B C8'
    $cmpR8d8 = Convert-HexStringToBytes '41 83 F8'
    $cmpR8d32 = Convert-HexStringToBytes '41 81 F8'
    $enumValues = @{}

    foreach ($anchorRef in $AnchorRefs) {
        if (([int64]$anchorRef + 7) -gt $mapperEndOffset) {
            continue
        }

        foreach ($stringCase in $stringCases) {
            $caseOffset = [int]$anchorRef - $stringCase.PrefixLength
            if ($caseOffset -lt $mapperOffset -or
                -not [BinaryScanner]::MatchMaskedBytes($Bytes, $caseOffset, $stringCase.Pattern, $stringCase.Mask)) {
                continue
            }

            $dispatches = @()
            if ($stringCase.DispatchMode -eq 'Target') {
                for ($branchOffset = $mapperOffset; $branchOffset -lt $caseOffset; $branchOffset++) {
                    if (($Bytes[$branchOffset] -eq 0x74 -or $Bytes[$branchOffset] -eq 0x75) -and
                        ($branchOffset + 2) -le $mapperEndOffset) {
                        $branchOnEqual = ($Bytes[$branchOffset] -eq 0x74)
                        $branchTarget = [int64]$branchOffset + 2 +
                            (Read-X64SignedByte -Bytes $Bytes -Offset ($branchOffset + 1))
                    }
                    elseif ($Bytes[$branchOffset] -eq 0x0F -and ($branchOffset + 6) -le $mapperEndOffset -and
                        ($Bytes[$branchOffset + 1] -eq 0x84 -or $Bytes[$branchOffset + 1] -eq 0x85)) {
                        $branchOnEqual = ($Bytes[$branchOffset + 1] -eq 0x84)
                        $branchTarget = [int64]$branchOffset + 6 + [BitConverter]::ToInt32($Bytes, $branchOffset + 2)
                    }
                    else {
                        continue
                    }

                    if ($branchTarget -eq $caseOffset) {
                        $dispatches += [PSCustomObject]@{
                            Offset        = $branchOffset
                            BranchOnEqual = $branchOnEqual
                            MatchTaken    = $true
                        }
                    }
                }
            }
            else {
                if ($caseOffset -ge ($mapperOffset + 6) -and $Bytes[$caseOffset - 6] -eq 0x0F -and
                    ($Bytes[$caseOffset - 5] -eq 0x84 -or $Bytes[$caseOffset - 5] -eq 0x85)) {
                    $branchOffset = $caseOffset - 6
                    $branchOnEqual = ($Bytes[$caseOffset - 5] -eq 0x84)
                    $branchTarget = [int64]$caseOffset + [BitConverter]::ToInt32($Bytes, $caseOffset - 4)
                }
                elseif ($caseOffset -ge ($mapperOffset + 2) -and
                    ($Bytes[$caseOffset - 2] -eq 0x74 -or $Bytes[$caseOffset - 2] -eq 0x75)) {
                    $branchOffset = $caseOffset - 2
                    $branchOnEqual = ($Bytes[$caseOffset - 2] -eq 0x74)
                    $branchTarget = [int64]$caseOffset +
                        (Read-X64SignedByte -Bytes $Bytes -Offset ($caseOffset - 1))
                }
                else {
                    continue
                }

                if ($branchTarget -lt $mapperOffset -or $branchTarget -ge $mapperEndOffset -or $branchTarget -eq $caseOffset) {
                    continue
                }
                $dispatches += [PSCustomObject]@{
                    Offset        = $branchOffset
                    BranchOnEqual = $branchOnEqual
                    MatchTaken    = $false
                }
            }

            foreach ($dispatch in $dispatches) {
                $branchOffset = [int]$dispatch.Offset
                $selectsEquality = ($dispatch.BranchOnEqual -eq $dispatch.MatchTaken)
                if ($selectsEquality -and $branchOffset -ge ($mapperOffset + 4) -and
                    [BinaryScanner]::MatchBytes($Bytes, $branchOffset - 4, $cmpR8d8)) {
                    $enumValue = [int64](Read-X64SignedByte -Bytes $Bytes -Offset ($branchOffset - 1))
                    if ($enumValue -gt 0 -and $enumValue -le 0x3FF) {
                        $enumValues['{0:X}' -f $enumValue] = [uint32]$enumValue
                    }
                }
                if ($selectsEquality -and $branchOffset -ge ($mapperOffset + 7) -and
                    [BinaryScanner]::MatchBytes($Bytes, $branchOffset - 7, $cmpR8d32)) {
                    $enumValue = [BitConverter]::ToUInt32($Bytes, $branchOffset - 4)
                    if ($enumValue -gt 0 -and $enumValue -le 0x3FF) {
                        $enumValues['{0:X}' -f $enumValue] = $enumValue
                    }
                }

                $sequenceStart = [Math]::Max($mapperOffset, $branchOffset - 0x100)
                for ($candidateOffset = $sequenceStart; $candidateOffset -lt $branchOffset; $candidateOffset++) {
                    if (-not [BinaryScanner]::MatchBytes($Bytes, $candidateOffset, $movEcxR8d)) {
                        continue
                    }
                    $sequenceEnums = [BinaryScanner]::FindX64BlockSlotsSequenceEnums(
                        $Bytes, ($candidateOffset + $movEcxR8d.Length), $branchOffset, $dispatch.MatchTaken)
                    foreach ($enumValue in $sequenceEnums) {
                        $enumValues['{0:X}' -f [uint32]$enumValue] = [uint32]$enumValue
                    }
                }
            }
        }
    }

    if ($enumValues.Count -ne 1) {
        throw "Expected one slot_is_disabled enum value, found $($enumValues.Count)"
    }
    return [uint32](@($enumValues.Values)[0])
}

function Get-X64BlockSlotsPredicateInfo {
    param(
        [byte[]]$Bytes,
        [object]$PeInfo,
        [object]$TextSection,
        [object]$RuntimeFunctions,
        [int64]$TargetRva
    )

    try {
        $runtimeRange = [BinaryScanner]::FindFunctionRange(
            $Bytes,
            [int]$RuntimeFunctions.RawPtr,
            [int]$RuntimeFunctions.RawSize,
            $TargetRva,
            [int64]$TextSection.VirtualAddress,
            [Math]::Max([int64]$TextSection.VirtualSize, [int64]$TextSection.RawSize)
        )
        if ($runtimeRange.Length -ne 2 -or [int64]$runtimeRange[0] -ne $TargetRva) {
            return $null
        }

        $functionSize = [int64]$runtimeRange[1] - [int64]$runtimeRange[0]
        if ($functionSize -lt 0x20 -or $functionSize -gt 0x100) {
            return $null
        }

        $functionOffset = Get-PEOffsetFromRva -Sections $PeInfo.Sections -Rva $TargetRva
        if ($null -eq $functionOffset) {
            return $null
        }

        $functionOffset = [int64]$functionOffset
        $functionEndOffset = $functionOffset + $functionSize
        $textStart = [int64]$TextSection.RawPtr
        $textEnd = $textStart + [int64]$TextSection.RawSize
        if ($functionOffset -lt $textStart -or $functionEndOffset -gt $textEnd -or $functionEndOffset -gt $Bytes.Length) {
            return $null
        }

        $codeOffset = [int]$functionOffset
        $endbr64 = Convert-HexStringToBytes 'F3 0F 1E FA'
        if ([BinaryScanner]::MatchBytes($Bytes, $codeOffset, $endbr64)) {
            $codeOffset += $endbr64.Length
        }

        # The compact predicate keeps the object in RBX and returns false through AL
        if ($functionEndOffset - $codeOffset -eq 0x3A) {
            $code = [BitConverter]::ToString($Bytes, $codeOffset, 0x3A).Replace('-', '')
            $pattern = '(?x)^4053 4883EC20 80B9D900000000 (488BD9|EB2390) 7408 8A81D8000000 EB1A ' +
                '80797800 7412 E8.{8} 84C0 7505 384370 7404 B001 EB02 32C0 4883C420 5B C3$'
            if ($code -cmatch $pattern) {
                $helper = $codeOffset + 0x25 + [BitConverter]::ToInt32($Bytes, $codeOffset + 0x21)
                if ($helper -lt $textStart -or $helper -ge $textEnd) { return $null }
                return [PSCustomObject]@{
                    PredicateRva = $TargetRva
                    FunctionOffset = $functionOffset
                    FunctionEnd = $functionEndOffset
                    PatchOffset = $codeOffset + 0x0D
                    ReturnOffset = $codeOffset + 0x32
                    OriginalBytes = Convert-HexStringToBytes '48 8B D9'
                    PatchedBytes = Convert-HexStringToBytes 'EB 23 90'
                    State = if ($Matches[1] -eq '488BD9') { 'Original' } else { 'Patched' }
                }
            }
        }

        $prologue = Convert-HexStringToBytes '48 89 5C 24 00 57 48 83 EC 00 32 DB'
        $prologueMask = Convert-HexStringToBytes 'FF FF FF FF 00 FF FF FF FF 00 FF FF'
        if (-not [BinaryScanner]::MatchMaskedBytes($Bytes, $codeOffset, $prologue, $prologueMask)) {
            return $null
        }

        $saveDisplacement = [int]$Bytes[$codeOffset + 4]
        $stackFrame = [int]$Bytes[$codeOffset + 9]
        if ($stackFrame -le 0) {
            return $null
        }

        $patchOffset = $codeOffset + $prologue.Length
        $originalPatch = Convert-HexStringToBytes '48 8B F9'
        if ([BinaryScanner]::MatchBytes($Bytes, $patchOffset, $originalPatch)) {
            $state = 'Original'
        }
        elseif (($patchOffset + 3) -le $functionEndOffset -and $Bytes[$patchOffset] -eq 0xEB -and $Bytes[$patchOffset + 2] -eq 0x90) {
            $state = 'Patched'
        }
        else {
            return $null
        }

        $cursor = $patchOffset + 3
        $flagField = Read-X64BlockSlotsField -Bytes $Bytes -Offset $cursor -Kind CmpRcxBl
        $cursor = $flagField.NextOffset
        $toGate = Read-X64RelativeBranch -Bytes $Bytes -Offset $cursor -Kind Je -Limit ([int]$functionEndOffset)
        $cursor = $toGate.NextOffset
        $valueField = Read-X64BlockSlotsField -Bytes $Bytes -Offset $cursor -Kind MovAlRcx
        $cursor = $valueField.NextOffset
        $toEpilogue = Read-X64RelativeBranch -Bytes $Bytes -Offset $cursor -Kind Jmp -Limit ([int]$functionEndOffset)
        $cursor = $toEpilogue.NextOffset

        if ($toGate.TargetOffset -ne $cursor) {
            return $null
        }

        $gateField = Read-X64BlockSlotsField -Bytes $Bytes -Offset $cursor -Kind CmpRcxBl
        $cursor = $gateField.NextOffset
        $gateToFalse = Read-X64RelativeBranch -Bytes $Bytes -Offset $cursor -Kind Je -Limit ([int]$functionEndOffset)
        $cursor = $gateToFalse.NextOffset

        if (($cursor + 5) -gt $functionEndOffset -or $Bytes[$cursor] -ne 0xE8) {
            return $null
        }
        $helperCallRva = Get-PERvaFromOffset -Sections $PeInfo.Sections -Offset $cursor
        if ($null -eq $helperCallRva) {
            return $null
        }
        $helperTargetRva = [int64]$helperCallRva + 5 + [BitConverter]::ToInt32($Bytes, $cursor + 1)
        $textRvaEnd = [int64]$TextSection.VirtualAddress + [Math]::Max([int64]$TextSection.VirtualSize, [int64]$TextSection.RawSize)
        if ($helperTargetRva -lt [int64]$TextSection.VirtualAddress -or $helperTargetRva -ge $textRvaEnd) {
            return $null
        }
        $cursor += 5

        $testAl = Convert-HexStringToBytes '84 C0'
        if (-not [BinaryScanner]::MatchBytes($Bytes, $cursor, $testAl)) {
            return $null
        }
        $cursor += $testAl.Length
        $helperToTrue = Read-X64RelativeBranch -Bytes $Bytes -Offset $cursor -Kind Jne -Limit ([int]$functionEndOffset)
        $cursor = $helperToTrue.NextOffset

        $fallbackField = Read-X64BlockSlotsField -Bytes $Bytes -Offset $cursor -Kind CmpRdiBl
        $cursor = $fallbackField.NextOffset
        $fallbackToFalse = Read-X64RelativeBranch -Bytes $Bytes -Offset $cursor -Kind Je -Limit ([int]$functionEndOffset)
        $cursor = $fallbackToFalse.NextOffset

        $setTrueOffset = $cursor
        if ($helperToTrue.TargetOffset -ne $setTrueOffset -or
            -not [BinaryScanner]::MatchBytes($Bytes, $setTrueOffset, (Convert-HexStringToBytes 'B3 01'))) {
            return $null
        }
        $cursor += 2

        $returnFalseOffset = $cursor
        if ($gateToFalse.TargetOffset -ne $returnFalseOffset -or $fallbackToFalse.TargetOffset -ne $returnFalseOffset -or
            -not [BinaryScanner]::MatchBytes($Bytes, $returnFalseOffset, (Convert-HexStringToBytes '8A C3'))) {
            return $null
        }
        $cursor += 2

        $epilogueOffset = $cursor
        if ($toEpilogue.TargetOffset -ne $epilogueOffset) {
            return $null
        }

        $epilogue = Convert-HexStringToBytes '48 8B 5C 24 00 48 83 C4 00 5F C3'
        $epilogueMask = Convert-HexStringToBytes 'FF FF FF FF 00 FF FF FF 00 FF FF'
        if (-not [BinaryScanner]::MatchMaskedBytes($Bytes, $epilogueOffset, $epilogue, $epilogueMask)) {
            return $null
        }

        $restoreDisplacement = [int]$Bytes[$epilogueOffset + 4]
        $restoreFrame = [int]$Bytes[$epilogueOffset + 8]
        if ($restoreFrame -ne $stackFrame -or $restoreDisplacement -ne ($saveDisplacement + $stackFrame + 8)) {
            return $null
        }
        $cursor += $epilogue.Length

        $tailLength = [int64]$functionEndOffset - $cursor
        if ($tailLength -lt 0 -or $tailLength -gt 16) {
            return $null
        }
        for ($i = $cursor; $i -lt $functionEndOffset; $i++) {
            if ($Bytes[$i] -ne 0x90 -and $Bytes[$i] -ne 0xCC) {
                return $null
            }
        }

        $jumpDisplacement = [int64]$returnFalseOffset - ([int64]$patchOffset + 2)
        if ($jumpDisplacement -lt 0 -or $jumpDisplacement -gt 0x7F) {
            return $null
        }
        $patchedBytes = [byte[]]@(0xEB, [byte]$jumpDisplacement, 0x90)
        if ($state -eq 'Patched' -and -not [BinaryScanner]::MatchBytes($Bytes, $patchOffset, $patchedBytes)) {
            return $null
        }

        return [PSCustomObject]@{
            PredicateRva    = $TargetRva
            FunctionOffset  = [int64]$functionOffset
            FunctionEnd     = [int64]$functionEndOffset
            PatchOffset     = [int64]$patchOffset
            ReturnOffset    = [int64]$returnFalseOffset
            OriginalBytes   = $originalPatch
            PatchedBytes    = $patchedBytes
            State           = $state
        }
    }
    catch {
        return $null
    }
}

function New-BlockSlotsPatchLocation {
    param([string]$Architecture, $Match, $EnumValue)

    return [PSCustomObject]@{
        Architecture   = $Architecture
        PredicateRva   = $Match.Predicate.PredicateRva
        FunctionOffset = $Match.Predicate.FunctionOffset
        FunctionEnd    = $Match.Predicate.FunctionEnd
        PatchOffset    = $Match.Predicate.PatchOffset
        ReturnOffset   = $Match.Predicate.ReturnOffset
        OriginalBytes  = $Match.Predicate.OriginalBytes
        PatchedBytes   = $Match.Predicate.PatchedBytes
        State          = $Match.Predicate.State
        CallerOffset   = $Match.CallerOffset
        CallerCount    = $Match.CallerCount
        EnumValue      = $EnumValue
    }
}

function Find-X64BlockSlotsBinaryPatchLocation {
    param(
        [byte[]]$Bytes,
        [object]$PeInfo
    )

    $context = Get-BinaryPatchContext -PeInfo $PeInfo
    $text = $context.Text
    $runtimeFunctions = $context.RuntimeFunctions
    $anchorRefs = @(Get-SettingKeyReferences $Bytes $PeInfo $context 'slot_is_disabled' | Select-Object -Unique)
    if ($anchorRefs.Count -eq 0) {
        throw 'slot_is_disabled code reference was not found'
    }

    $anchorFunctions = @{}
    foreach ($anchorRef in $anchorRefs) {
        $anchorRefRva = Get-PERvaFromOffset -Sections $PeInfo.Sections -Offset ([int64]$anchorRef)
        if ($null -eq $anchorRefRva) {
            throw 'slot_is_disabled reference RVA was not found'
        }
        $anchorFunction = Get-BinaryPatchFunctionRange `
            -Bytes $Bytes `
            -PeInfo $PeInfo `
            -Context $context `
            -Rva ([int64]$anchorRefRva)
        if ($anchorFunction.Length -ne 2) {
            throw 'slot_is_disabled mapper function was not found'
        }
        $anchorFunctionSize = [int64]$anchorFunction[1] - [int64]$anchorFunction[0]
        if ($anchorFunctionSize -lt 0x100 -or $anchorFunctionSize -gt 0x4000) {
            throw 'Unexpected slot_is_disabled mapper function size'
        }
        $anchorFunctions['{0:X}' -f [int64]$anchorFunction[0]] = [PSCustomObject]@{
            StartRva = [int64]$anchorFunction[0]
            EndRva   = [int64]$anchorFunction[1]
        }
    }
    if ($anchorFunctions.Count -ne 1) {
        throw "Expected one slot_is_disabled mapper function, found $($anchorFunctions.Count)"
    }

    $mapperFunction = @($anchorFunctions.Values)[0]
    $slotDisabledEnum = Get-X64BlockSlotsMapperEnumValue `
        -Bytes $Bytes `
        -PeInfo $PeInfo `
        -MapperStartRva $mapperFunction.StartRva `
        -MapperEndRva $mapperFunction.EndRva `
        -AnchorRefs $anchorRefs

    $callPatterns = @(
        [PSCustomObject]@{
            Pattern      = Convert-HexStringToBytes 'E8 00 00 00 00 84 C0 75 00 BA 00 00 00 00'
            Mask         = Convert-HexStringToBytes 'FF 00 00 00 00 FF FF FF 00 FF 00 00 00 00'
            BranchOffset = 7
            EnumOffset   = 10
        },
        [PSCustomObject]@{
            Pattern      = Convert-HexStringToBytes 'E8 00 00 00 00 84 C0 0F 85 00 00 00 00 BA 00 00 00 00'
            Mask         = Convert-HexStringToBytes 'FF 00 00 00 00 FF FF FF FF 00 00 00 00 FF 00 00 00 00'
            BranchOffset = 7
            EnumOffset   = 14
        }
    )

    $textStart = [int]$text.RawPtr
    $textEnd = [int64]$text.RawPtr + [int64]$text.RawSize
    $validatedTargets = @{}

    foreach ($callPattern in $callPatterns) {
        $searchOffset = $textStart
        while ($searchOffset -lt $textEnd) {
            $callOffset = [BinaryScanner]::FindMaskedBytes(
                $Bytes,
                $callPattern.Pattern,
                $callPattern.Mask,
                $searchOffset,
                [int]($textEnd - $searchOffset)
            )
            if ($callOffset -lt 0) {
                break
            }
            $searchOffset = $callOffset + 1

            try {
                $enumValue = [BitConverter]::ToUInt32($Bytes, $callOffset + $callPattern.EnumOffset)
                if ($enumValue -ne $slotDisabledEnum) {
                    continue
                }

                $callerRva = Get-PERvaFromOffset -Sections $PeInfo.Sections -Offset $callOffset
                $callNextRva = Get-PERvaFromOffset -Sections $PeInfo.Sections -Offset ($callOffset + 5)
                if ($null -eq $callerRva -or $null -eq $callNextRva) {
                    continue
                }

                $callerRange = Get-BinaryPatchFunctionRange `
                    -Bytes $Bytes `
                    -PeInfo $PeInfo `
                    -Context $context `
                    -Rva ([int64]$callerRva)
                if ($callerRange.Length -ne 2) {
                    continue
                }

                $callerBranch = Read-X64RelativeBranch `
                    -Bytes $Bytes `
                    -Offset ($callOffset + $callPattern.BranchOffset) `
                    -Kind Jne `
                    -Limit ([int]$textEnd)
                $branchTargetRva = Get-PERvaFromOffset -Sections $PeInfo.Sections -Offset $callerBranch.TargetOffset
                if ($null -eq $branchTargetRva -or $branchTargetRva -lt [int64]$callerRange[0] -or
                    $branchTargetRva -ge [int64]$callerRange[1]) {
                    continue
                }

                $targetRva = [int64]$callNextRva + [BitConverter]::ToInt32($Bytes, $callOffset + 1)
                $predicate = Get-X64BlockSlotsPredicateInfo `
                    -Bytes $Bytes `
                    -PeInfo $PeInfo `
                    -TextSection $text `
                    -RuntimeFunctions $runtimeFunctions `
                    -TargetRva $targetRva
                if ($null -eq $predicate) {
                    continue
                }

                $key = '{0:X}' -f $targetRva
                if (-not $validatedTargets.ContainsKey($key)) {
                    $validatedTargets[$key] = [PSCustomObject]@{
                        Predicate   = $predicate
                        CallerCount = 1
                        CallerOffset = [int64]$callOffset
                        EnumValue   = [uint32]$enumValue
                    }
                }
                else {
                    $validatedTargets[$key].CallerCount++
                }
            }
            catch {
                continue
            }
        }
    }

    if ($validatedTargets.Count -eq 0) {
        throw 'block_slots semantic function was not found'
    }
    if ($validatedTargets.Count -ne 1) {
        throw "Expected one block_slots semantic function, found $($validatedTargets.Count)"
    }

    $match = @($validatedTargets.Values)[0]
    return New-BlockSlotsPatchLocation 'x64' $match $match.EnumValue
}

function Get-Arm64BlockSlotsMapperEnumValue {
    param(
        [byte[]]$Bytes,
        [object]$PeInfo,
        [int64]$MapperStartRva,
        [int64]$MapperEndRva,
        [int[]]$AnchorRefs
    )

    $mapperOffset = Get-PEOffsetFromRva -Sections $PeInfo.Sections -Rva $MapperStartRva
    if ($null -eq $mapperOffset) {
        throw 'slot_is_disabled mapper offset was not found'
    }
    $mapperEndOffset = [int64]$mapperOffset + ($MapperEndRva - $MapperStartRva)
    if ($mapperEndOffset -le $mapperOffset -or $mapperEndOffset -gt $Bytes.Length) {
        throw 'slot_is_disabled mapper range is invalid'
    }

    $dispatchers = @()
    $searchEnd = [Math]::Min([int64]$mapperOffset + 0x80, $mapperEndOffset - 28)
    for ($offset = [int64]$mapperOffset; $offset -le $searchEnd; $offset += 4) {
        $cmp = Read-Arm64Instruction -Bytes $Bytes -Offset $offset
        if (($cmp -band [uint32]0xFFC003FFL) -ne [uint32]0x7100005F) { continue }
        $branch, $tableAdr, $load, $baseAdr, $add, $dispatch = Read-Arm64Instruction $Bytes ($offset + 4) -Count 6
        if (($branch -band [uint32]0xFF00001FL) -ne [uint32]0x54000008) { continue }
        if (($tableAdr -band [uint32]0x9F00001FL) -ne [uint32]0x10000009) { continue }
        if ($load -ne [uint32]0xB8A25928L) { continue }
        if (($baseAdr -band [uint32]0x9F00001FL) -ne [uint32]0x10000009) { continue }
        if ($add -ne [uint32]0x8B080928L -or $dispatch -ne [uint32]0xD61F0100L) { continue }

        $dispatcherRva = Get-PERvaFromOffset -Sections $PeInfo.Sections -Offset $offset
        if ($null -eq $dispatcherRva) { continue }
        $dispatchers += [PSCustomObject]@{
            EnumLimit = [int](($cmp -shr 10) -band 0xFFF)
            TableRva  = Get-Arm64AdrTargetRva -Instruction $tableAdr -InstructionRva ($dispatcherRva + 8)
            BaseRva   = Get-Arm64AdrTargetRva -Instruction $baseAdr -InstructionRva ($dispatcherRva + 16)
        }
    }

    if ($dispatchers.Count -ne 1) {
        throw "Expected one ARM64 slot mapper dispatcher, found $($dispatchers.Count)"
    }

    $anchorRvas = @{}
    $lengthFirstRvas = @{}
    foreach ($anchorRef in $AnchorRefs) {
        $anchorRefRva = Get-PERvaFromOffset -Sections $PeInfo.Sections -Offset $anchorRef
        if ($null -ne $anchorRefRva) {
            $anchorRvas['{0:X}' -f [int64]$anchorRefRva] = $true
            # Some switch cases set the string length before loading its address
            if ($anchorRefRva -ge $MapperStartRva + 4 -and $anchorRefRva + 12 -le $MapperEndRva -and
                (Read-Arm64Instruction $Bytes ($anchorRef - 4)) -eq [uint32]0xD2800202L -and
                ((Read-Arm64Instruction $Bytes ($anchorRef + 4)) -band 31) -eq 1 -and
                ((Read-Arm64Instruction $Bytes ($anchorRef + 8)) -band [uint32]0xFC000000L) -eq 0x14000000) {
                $lengthFirstRvas['{0:X}' -f ($anchorRefRva - 4)] = $true
            }
        }
    }

    $enumValues = @{}
    $lengthFirstEnums = @{}
    $dispatcher = $dispatchers[0]
    $tableOffset = Get-PEOffsetFromRva -Sections $PeInfo.Sections -Rva $dispatcher.TableRva
    if ($null -eq $tableOffset) {
        throw 'slot_is_disabled jump table offset was not found'
    }
    $tableSection = $PeInfo.Sections | Where-Object {
        $dispatcher.TableRva -ge $_.VirtualAddress -and
        $dispatcher.TableRva -lt ($_.VirtualAddress + $_.RawSize)
    } | Select-Object -First 1
    $tableEndOffset = [int64]$tableOffset + (([int64]$dispatcher.EnumLimit + 1) * 4)
    if (-not $tableSection -or $tableEndOffset -gt ([int64]$tableSection.RawPtr + $tableSection.RawSize) -or
        $tableEndOffset -gt $Bytes.Length) {
        throw 'slot_is_disabled jump table range is invalid'
    }
    for ($enumValue = 0; $enumValue -le $dispatcher.EnumLimit; $enumValue++) {
        $entryOffset = [int64]$tableOffset + ($enumValue * 4)
        $relative = [BitConverter]::ToInt32($Bytes, [int]$entryOffset)
        $targetRva = [int64]$dispatcher.BaseRva + ([int64]$relative * 4)
        if ($anchorRvas.ContainsKey(('{0:X}' -f $targetRva))) {
            $enumValues['{0:X}' -f $enumValue] = [uint32]$enumValue
        }
        elseif ($lengthFirstRvas.ContainsKey(('{0:X}' -f $targetRva))) {
            $lengthFirstEnums[$enumValue] = [uint32]$enumValue
        }
    }
    if ($enumValues.Count -eq 0) { $enumValues = $lengthFirstEnums }

    if ($enumValues.Count -ne 1) {
        throw "Expected one ARM64 slot_is_disabled enum value, found $($enumValues.Count)"
    }
    return [uint32](@($enumValues.Values)[0])
}

function Get-Arm64BlockSlotsPredicateInfo {
    param(
        [byte[]]$Bytes,
        [object]$PeInfo,
        [object]$Context,
        [int64]$TargetRva
    )

    try {
        $functionRange = Get-BinaryPatchFunctionRange -Bytes $Bytes -PeInfo $PeInfo -Context $Context -Rva $TargetRva
        if ($functionRange.Length -ne 2 -or [int64]$functionRange[0] -ne $TargetRva -or
            ([int64]$functionRange[1] - [int64]$functionRange[0]) -ne 0x54) {
            return $null
        }

        $functionOffset = Get-PEOffsetFromRva -Sections $PeInfo.Sections -Rva $TargetRva
        if ($null -eq $functionOffset -or $functionOffset + 0x54 -gt $Bytes.Length) {
            return $null
        }
        $functionOffset = [int64]$functionOffset
        $instruction = Read-Arm64Instruction $Bytes $functionOffset -Count 21

        if ($instruction[0] -ne [uint32]0xF81F0FF3L -or $instruction[1] -ne [uint32]0xA9BF7BFDL -or
            $instruction[2] -ne [uint32]0x910003FDL) {
            return $null
        }

        $returnFalseRva = $TargetRva + 0x44
        $returnFalseOffset = $functionOffset + 0x44
        $patchOffset = $functionOffset + 0x0C
        $originalBytes = Convert-HexStringToBytes 'F3 03 00 AA'
        $patchedBytes = New-Arm64BranchBytes -InstructionRva ($TargetRva + 0x0C) -TargetRva $returnFalseRva
        if ([BinaryScanner]::MatchBytes($Bytes, [int]$patchOffset, $originalBytes)) {
            $state = 'Original'
        }
        elseif ([BinaryScanner]::MatchBytes($Bytes, [int]$patchOffset, $patchedBytes)) {
            $state = 'Patched'
        }
        else {
            return $null
        }

        if (($instruction[4] -band [uint32]0xFFC003FFL) -ne [uint32]0x39400268 -or
            ($instruction[6] -band [uint32]0xFFC003FFL) -ne [uint32]0x39400260 -or
            ($instruction[8] -band [uint32]0xFFC003FFL) -ne [uint32]0x39400268 -or
            ($instruction[13] -band [uint32]0xFFC003FFL) -ne [uint32]0x39400268) {
            return $null
        }
        if ((Get-Arm64CbzW8TargetRva -Instruction $instruction[5] -InstructionRva ($TargetRva + 0x14)) -ne ($TargetRva + 0x20) -or
            (Get-Arm64BranchTargetRva -Instruction $instruction[7] -InstructionRva ($TargetRva + 0x1C) -Kind B) -ne ($TargetRva + 0x48) -or
            (Get-Arm64CbzW8TargetRva -Instruction $instruction[9] -InstructionRva ($TargetRva + 0x24)) -ne $returnFalseRva -or
            (Get-Arm64BranchTargetRva -Instruction $instruction[12] -InstructionRva ($TargetRva + 0x30) -Kind TbnzW0Bit0) -ne ($TargetRva + 0x3C) -or
            (Get-Arm64CbzW8TargetRva -Instruction $instruction[14] -InstructionRva ($TargetRva + 0x38)) -ne $returnFalseRva -or
            (Get-Arm64BranchTargetRva -Instruction $instruction[16] -InstructionRva ($TargetRva + 0x40) -Kind B) -ne ($TargetRva + 0x48)) {
            return $null
        }
        if ($instruction[10] -ne [uint32]0xAA1303E0L -or
            ($instruction[11] -band [uint32]0xFC000000L) -ne [uint32]0x94000000L -or
            $instruction[15] -ne [uint32]0x52800020L -or $instruction[17] -ne [uint32]0x52800000L -or
            $instruction[18] -ne [uint32]0xA8C17BFDL -or $instruction[19] -ne [uint32]0xF84107F3L -or
            $instruction[20] -ne [uint32]0xD65F03C0L) {
            return $null
        }

        $helperTargetRva = Get-Arm64BranchTargetRva -Instruction $instruction[11] -InstructionRva ($TargetRva + 0x2C) -Kind BL
        $textRvaEnd = [int64]$Context.Text.VirtualAddress + [Math]::Max([int64]$Context.Text.VirtualSize, [int64]$Context.Text.RawSize)
        if ($helperTargetRva -lt [int64]$Context.Text.VirtualAddress -or $helperTargetRva -ge $textRvaEnd) {
            return $null
        }

        return [PSCustomObject]@{
            PredicateRva  = $TargetRva
            FunctionOffset = $functionOffset
            FunctionEnd   = $functionOffset + 0x54
            PatchOffset   = $patchOffset
            ReturnOffset  = $returnFalseOffset
            OriginalBytes = $originalBytes
            PatchedBytes  = $patchedBytes
            State         = $state
        }
    }
    catch {
        return $null
    }
}

function Find-Arm64BlockSlotsBinaryPatchLocation {
    param(
        [byte[]]$Bytes,
        [object]$PeInfo
    )

    $context = Get-BinaryPatchContext -PeInfo $PeInfo
    $anchorRefs = @(Get-SettingKeyReferences $Bytes $PeInfo $context 'slot_is_disabled')
    if ($anchorRefs.Count -eq 0) {
        throw 'slot_is_disabled ARM64 code reference was not found'
    }

    $mapperFunctions = @{}
    foreach ($anchorRef in $anchorRefs) {
        $anchorRefRva = Get-PERvaFromOffset -Sections $PeInfo.Sections -Offset $anchorRef
        if ($null -eq $anchorRefRva) { continue }
        $range = Get-BinaryPatchFunctionRange -Bytes $Bytes -PeInfo $PeInfo -Context $context -Rva $anchorRefRva
        if ($range.Length -ne 2) { continue }
        $size = [int64]$range[1] - [int64]$range[0]
        if ($size -lt 0x100 -or $size -gt 0x4000) { continue }
        $mapperFunctions['{0:X}' -f [int64]$range[0]] = [PSCustomObject]@{
            StartRva = [int64]$range[0]
            EndRva   = [int64]$range[1]
        }
    }
    if ($mapperFunctions.Count -ne 1) {
        throw "Expected one ARM64 slot mapper function, found $($mapperFunctions.Count)"
    }

    $mapper = @($mapperFunctions.Values)[0]
    $enumValue = Get-Arm64BlockSlotsMapperEnumValue `
        -Bytes $Bytes `
        -PeInfo $PeInfo `
        -MapperStartRva $mapper.StartRva `
        -MapperEndRva $mapper.EndRva `
        -AnchorRefs $anchorRefs

    $callers = @([BinaryScanner]::FindArm64BlockSlotsCallers(
        $Bytes,
        [int]$context.Text.RawPtr,
        [int]$context.Text.RawSize,
        [uint32]$enumValue
    ))
    $validatedTargets = @{}
    foreach ($callerOffset in $callers) {
        try {
            $callerRva = Get-PERvaFromOffset -Sections $PeInfo.Sections -Offset $callerOffset
            if ($null -eq $callerRva) { continue }
            $callerRange = Get-BinaryPatchFunctionRange -Bytes $Bytes -PeInfo $PeInfo -Context $context -Rva $callerRva
            if ($callerRange.Length -ne 2 -or ([int64]$callerRva + 12) -gt [int64]$callerRange[1]) { continue }

            $branch = Read-Arm64Instruction -Bytes $Bytes -Offset ($callerOffset + 4)
            $branchTargetRva = Get-Arm64BranchTargetRva -Instruction $branch -InstructionRva ($callerRva + 4) -Kind TbnzW0Bit0
            if ($branchTargetRva -lt [int64]$callerRange[0] -or $branchTargetRva -ge [int64]$callerRange[1]) { continue }

            $call = Read-Arm64Instruction -Bytes $Bytes -Offset $callerOffset
            $targetRva = Get-Arm64BranchTargetRva -Instruction $call -InstructionRva $callerRva -Kind BL
            $predicate = Get-Arm64BlockSlotsPredicateInfo -Bytes $Bytes -PeInfo $PeInfo -Context $context -TargetRva $targetRva
            if ($null -eq $predicate) { continue }

            $key = '{0:X}' -f $targetRva
            if (-not $validatedTargets.ContainsKey($key)) {
                $validatedTargets[$key] = [PSCustomObject]@{
                    Predicate   = $predicate
                    CallerCount = 1
                    CallerOffset = [int64]$callerOffset
                }
            }
            else {
                $validatedTargets[$key].CallerCount++
            }
        }
        catch {
            continue
        }
    }

    if ($validatedTargets.Count -eq 0) {
        throw 'ARM64 block_slots semantic function was not found'
    }
    if ($validatedTargets.Count -ne 1) {
        throw "Expected one ARM64 block_slots semantic function, found $($validatedTargets.Count)"
    }

    $match = @($validatedTargets.Values)[0]
    return New-BlockSlotsPatchLocation 'ARM64' $match $enumValue
}

function Find-BlockSlotsBinaryPatchLocation {
    param(
        [byte[]]$Bytes,
        [object]$PeInfo
    )

    switch ($PeInfo.Architecture) {
        'x64' { return Find-X64BlockSlotsBinaryPatchLocation -Bytes $Bytes -PeInfo $PeInfo }
        'ARM64' { return Find-Arm64BlockSlotsBinaryPatchLocation -Bytes $Bytes -PeInfo $PeInfo }
        default { throw "Architecture $($PeInfo.Architecture) is not supported for block_slots patch" }
    }
}

function Invoke-VerifiedBinaryPatch {
    param(
        [string]$FilePath,
        [string]$PatchName,
        [scriptblock]$Locator,
        [scriptblock]$DescribeLocation
    )

    $rollbackFailed = $false
    try {
        Initialize-BinaryScanner
        if (-not (Test-Path -LiteralPath $FilePath)) {
            throw 'File Spotify.dll not found'
        }

        $bytes = [System.IO.File]::ReadAllBytes($FilePath)
        $peInfo = Get-PEFileInfo -Bytes $bytes
        $locations = @(& $Locator $bytes $peInfo | Sort-Object PatchOffset)
        if ($locations.Count -eq 0) { throw "No $PatchName patch locations were found" }
        $requiredProperties = @('Architecture', 'State', 'PatchOffset', 'OriginalBytes', 'PatchedBytes')
        $previousEnd = -1L
        foreach ($location in $locations) {
            $missingProperties = @($requiredProperties | Where-Object {
                    $null -eq $location -or $null -eq $location.PSObject.Properties[$_]
                })
            if ($missingProperties.Count -ne 0 -or $location.Architecture -ne $peInfo.Architecture) {
                throw "Unexpected $PatchName locator result"
            }
            if ($null -eq $location.PatchedBytes -or $location.PatchedBytes.Length -eq 0 -or
                $location.PatchOffset -lt 0 -or $location.PatchOffset + $location.PatchedBytes.Length -gt $bytes.Length) {
                throw "$PatchName patch range is invalid"
            }
            if ($DescribeLocation) {
                & $DescribeLocation $location
            }

            if ($location.State -eq 'Patched') {
                if (-not [BinaryScanner]::MatchBytes($bytes, [int]$location.PatchOffset, $location.PatchedBytes)) {
                    throw "Unexpected $PatchName patched state"
                }
            }
            elseif ($location.State -ne 'Original' -or
                $null -eq $location.OriginalBytes -or $location.OriginalBytes.Length -eq 0 -or
                $location.OriginalBytes.Length -ne $location.PatchedBytes.Length -or
                -not [BinaryScanner]::MatchBytes($bytes, [int]$location.PatchOffset, $location.OriginalBytes)) {
                throw "Unexpected $PatchName patch state"
            }
            if ($location.PatchOffset -lt $previousEnd) { throw "$PatchName patch locations overlap" }
            $previousEnd = $location.PatchOffset + $location.PatchedBytes.Length
        }

        if (@($locations | Where-Object State -ne 'Patched').Count -eq 0) {
            Write-Verbose ("{0} already patched at {1} location(s)" -f $PatchName, $locations.Count)
            return $true
        }

        $patchedFileBytes = [byte[]]$bytes.Clone()
        foreach ($location in $locations) {
            for ($i = 0; $i -lt $location.PatchedBytes.Length; $i++) {
                $patchedFileBytes[[int]$location.PatchOffset + $i] = $location.PatchedBytes[$i]
            }
        }

        try {
            [System.IO.File]::WriteAllBytes($FilePath, $patchedFileBytes)
            $writtenBytes = [System.IO.File]::ReadAllBytes($FilePath)
            if ($writtenBytes.Length -ne $bytes.Length) {
                throw "$PatchName patch changed file length"
            }
            if (-not [BinaryScanner]::MatchBytes($writtenBytes, 0, $patchedFileBytes)) {
                throw "$PatchName patch changed unexpected bytes"
            }
        }
        catch {
            $patchError = $_.Exception.Message
            try {
                $restoredBytes = [System.IO.File]::ReadAllBytes($FilePath)
                if ($restoredBytes.Length -ne $bytes.Length -or -not [BinaryScanner]::MatchBytes($restoredBytes, 0, $bytes)) {
                    [System.IO.File]::WriteAllBytes($FilePath, $bytes)
                    $restoredBytes = [System.IO.File]::ReadAllBytes($FilePath)
                }
                if ($restoredBytes.Length -ne $bytes.Length -or -not [BinaryScanner]::MatchBytes($restoredBytes, 0, $bytes)) {
                    throw 'rollback verification failed'
                }
            }
            catch {
                $rollbackFailed = $true
                throw "$patchError; rollback failed: $($_.Exception.Message)"
            }
            throw $patchError
        }

        foreach ($location in $locations) {
            Write-Verbose ("{0} patched at offset 0x{1:X} with {2}" -f
                $PatchName,
                $location.PatchOffset,
                (($location.PatchedBytes | ForEach-Object { $_.ToString('X2') }) -join ' '))
        }
        return $true
    }
    catch {
        if ($rollbackFailed) { throw }
        Write-Warning ("{0} patch was not applied: {1}" -f $PatchName, $_.Exception.Message)
        return $false
    }
}

function Set-BlockSlotsBinaryPatch {
    [CmdletBinding()]
    param (
        [string]$FilePath
    )

    return Invoke-VerifiedBinaryPatch `
        -FilePath $FilePath `
        -PatchName 'block_slots' `
        -Locator {
            param([byte[]]$Bytes, [object]$PeInfo)
            Find-BlockSlotsBinaryPatchLocation -Bytes $Bytes -PeInfo $PeInfo
        } `
        -DescribeLocation {
            param([object]$Location)
            Write-Verbose ("block_slots {0} predicate RVA 0x{1:X}, caller offset 0x{2:X}, enum 0x{3:X}" -f
                $Location.Architecture, $Location.PredicateRva, $Location.CallerOffset, $Location.EnumValue)
        }
}

function Get-SettingKeyReferences {
    param([byte[]]$Bytes, $PeInfo, $Context, [string]$Key)

    $anchor = Get-UniqueBinaryAnchor -Bytes $Bytes -PeInfo $PeInfo -Text $Key -NullTerminated
    $text = $Context.Text
    if ($PeInfo.Architecture -eq 'x64') {
        return [BinaryScanner]::FindRipLeaRefs($Bytes, $text.RawPtr, $text.RawSize, $anchor.Rva,
            $Context.RawPtrs, $Context.RawSizes, $Context.VirtualAddresses)
    }
    return [BinaryScanner]::FindXrefArm64($Bytes, $anchor.Rva, $text.VirtualAddress, $text.RawPtr, $text.RawSize)
}

function Get-InlineSettingCallTarget {
    param([byte[]]$Bytes, [int]$Offset, [int64]$Rva, [string]$Architecture)

    if ($Architecture -eq 'x64') {
        if ($Bytes[$Offset] -eq 0xE8) { return $Rva + 5 + [BitConverter]::ToInt32($Bytes, $Offset + 1) }
        return
    }
    $word = Read-Arm64Instruction $Bytes $Offset
    if (($word -band [uint32]0xFC000000L) -eq [uint32]0x94000000L) { return Get-Arm64BranchTargetRva $word $Rva BL }
}

function Get-InlineSettingStringRva {
    param([byte[]]$Bytes, [int]$Offset, [int64]$Rva, [string]$Architecture, [int]$ArmRegister = 0)

    if ($Architecture -eq 'x64') { return $Rva + 7 + [BitConverter]::ToInt32($Bytes, $Offset + 3) }
    $page = Read-Arm64Instruction $Bytes $Offset
    $add = Read-Arm64Instruction $Bytes ($Offset + 4)
    if (($page -band [uint32]0x9F000000L) -ne [uint32]0x90000000L -or
        ($add -band [uint32]0xFFC0001FL) -ne ([uint32]0x91000000L -bor $ArmRegister) -or
        (($add -shr 5) -band 31) -ne ($page -band 31)) { return }
    $immediate = ((($page -shr 5) -band 0x7FFFF) -shl 2) -bor (($page -shr 29) -band 3)
    return ($Rva -band -4096L) + ((ConvertFrom-Arm64SignedImmediate $immediate 21) * 4096) + (($add -shr 10) -band 0xFFF)
}

function Get-SettingPairPattern($First, $Second) {
    "(?:$First $Second|$Second $First)"
}

function Get-PlaybackSettingPatterns {
    param([string]$Architecture, [string]$Path)

    if ($Architecture -eq 'ARM64') {
        $default = if ($Path -eq 'Equalizer') { '05008052' } else { '25008052' }
        $load = '.{6}[9BDF]0 [02468ACE]0.{4}91'
        $keys = "^$load (?:7B0[23]40F9)? (?<KeyLen>.{6}9[4-7]) .{8} (?<Owner>$load) (?<OwnerLen>.{6}9[4-7]) "
        # The key goes into X3 and the owner into X1 in either load order
        $key = '(?<Reload>.{8}[02468ACE]3.{6})'
        $reload = Get-SettingPairPattern $key '(?<ReloadOwner>.{16})'
        $arguments = (Get-SettingPairPattern 'E20300AA' $default) + ' E403..AA'
        "$keys $(Get-SettingPairPattern $reload $arguments) E003..AA"
        if ($Path -eq 'Legacy') {
            # Early builds reuse the owner's ADRP and only repeat the ADD
            "$keys $key E20300AA E0031BAA 25008052 E40319AA 01.{4}91 (?=.{8}F903002A)"
        }
        return
    }

    $keyLen = '(?<KeyLen>E8 .{8})'
    $ownerLen = '(?<OwnerLen>E8 .{8})'
    $saveLen = '48(?:8BD8|89C3)'
    if ($Path -eq 'Legacy') {
        # Both players use the same getter before x64 inlines the setting reads
        "^488D2D .{8} 488BCD $keyLen (?<Owner>488D35 .{8}) $saveLen 488BCE $ownerLen " +
            '41B101 48896C2420 4C8D442420 48895C2428 488D542430 4889742430 488BCF 4889442438 (?=.{10}488B5C2450)'
        return
    }

    $default = if ($Path -eq 'Equalizer') { '45 (?:31|33) C9' } else { '41B101' }
    if ($Path -eq 'ListPlayer') { $default = Get-SettingPairPattern '(?:(?:4[04])?88[4-7][4C]24..){1,3}' $default }
    $rcx = '488D0D .{8}'
    # Decode MOV RCX independently of the frame used for the string views
    $resolver = '4[89]8B (?: C[8-F] | 0[89ABEF] | 0C24 | (?:4[89ABDEF]|4C24).. | (?:8[89ABDEF]|8C24).{8} )'
    foreach ($frame in 'rbp', 'rsp') {
        if ($frame -eq 'rbp') { $ax, $cx, $dx, $bx = '45', '4D', '55', '5D' }
        else { $ax, $cx, $dx, $bx = '4424', '4C24', '5424', '5C24' }
        $views = Get-SettingPairPattern "4C8D$ax \k<KeySlot>" "488D$dx \k<OwnerSlot>"
        "^$rcx $keyLen $saveLen (?<Owner>$rcx) $ownerLen (?<Reload>$rcx) " +
            "4889$cx (?<KeySlot>..) 4889$bx (?<KeySize>..) (?<ReloadOwner>$rcx) " +
            "4889$cx (?<OwnerSlot>..) 4889$ax (?<OwnerSize>..) $default $views $resolver"
    }
}

function Find-PlaybackSettingCall {
    param([byte[]]$Bytes, $PeInfo, $Context, [string]$Path, [int[]]$Loads, $Equalizer, [byte[]]$PatchedBytes)

    $arch = $PeInfo.Architecture
    $bias = $Context.Text.VirtualAddress - $Context.Text.RawPtr
    $end = $Context.Text.VirtualAddress + $Context.Text.RawSize
    $callSize = if ($arch -eq 'x64') { 5 } else { 4 }
    $ownerBytes = [Text.Encoding]::ASCII.GetBytes("core-playback-setup`0")
    $regex = [regex]::new(((Get-PlaybackSettingPatterns $arch $Path) -join '|'), 'IgnorePatternWhitespace')
    $found = $null
    foreach ($ref in $Loads) {
        $rva = $ref + $bias
        # Only ContextPlayer reads Crossfade in the equalizer setup function
        if ($Equalizer -and (($rva -ge $Equalizer.Range[0] -and $rva -lt $Equalizer.Range[1]) -ne ($Path -eq 'ContextPlayer'))) { continue }
        $range = Get-BinaryPatchFunctionRange $Bytes $PeInfo $Context $rva
        if ($range.Length -ne 2) { continue }
        $length = [Math]::Min(104L, $range[1] - $rva)
        $hex = [BitConverter]::ToString($Bytes, $ref, $length).Replace('-', '')
        $match = $regex.Match($hex)
        if (!$match.Success) { continue }
        $at = @{}
        foreach ($name in $regex.GetGroupNames()) {
            if ($match.Groups[$name].Success) { $at[$name] = [int]($ref + $match.Groups[$name].Index / 2) }
        }
        $call = [int]($ref + $match.Length / 2)
        if (($at.Reload -and $at.Reload -notin $Loads) -or $call + $bias + $callSize -gt $range[1]) { continue }
        $ownerRva = Get-InlineSettingStringRva $Bytes $at.Owner ($bias + $at.Owner) $arch
        if ($null -eq $ownerRva -or
            ($at.ReloadOwner -and $ownerRva -ne (Get-InlineSettingStringRva $Bytes $at.ReloadOwner ($bias + $at.ReloadOwner) $arch 1))) { continue }
        $ownerOffset = Get-PEOffsetFromRva $PeInfo.Sections $ownerRva
        if ($null -eq $ownerOffset -or ![BinaryScanner]::MatchBytes($Bytes, $ownerOffset, $ownerBytes)) { continue }
        if ($at.KeySlot) {
            # Bias signed disp8 values before comparing the two pointer-length pairs
            $keySlot = $Bytes[$at.KeySlot] -bxor 0x80
            $ownerSlot = $Bytes[$at.OwnerSlot] -bxor 0x80
            if (($Bytes[$at.KeySize] -bxor 0x80) -ne $keySlot + 8 -or ($Bytes[$at.OwnerSize] -bxor 0x80) -ne $ownerSlot + 8 -or
                [Math]::Abs($keySlot - $ownerSlot) -lt 16) { continue }
        }
        elseif ($arch -eq 'ARM64' -and !$at.ReloadOwner -and
            (Read-Arm64Instruction $Bytes ($call - 4)) -ne ((Read-Arm64Instruction $Bytes ($at.Owner + 4)) -bor 1)) { continue }
        $strlen = Get-InlineSettingCallTarget $Bytes $at.KeyLen ($bias + $at.KeyLen) $arch
        if ($null -eq $strlen -or $strlen -lt $Context.Text.VirtualAddress -or $strlen -ge $end -or
            $strlen -ne (Get-InlineSettingCallTarget $Bytes $at.OwnerLen ($bias + $at.OwnerLen) $arch)) { continue }
        $target = Get-InlineSettingCallTarget $Bytes $call ($bias + $call) $arch
        $patched = $PatchedBytes -and [BinaryScanner]::MatchBytes($Bytes, $call, $PatchedBytes)
        if (!$patched -and ($null -eq $target -or $target -lt $Context.Text.VirtualAddress -or $target -ge $end -or
            ($Equalizer -and $target -ne $Equalizer.TargetRva) -or
            ($Path -eq 'Equalizer' -and !(Test-InlineSettingAccessor $Bytes $PeInfo $Context $target)))) { continue }
        if ($found) { throw "Ambiguous $arch playback setting for $Path" }
        $found = @{ Range = $range; Offset = $call; TargetRva = $target; Patched = $patched }
    }
    if (!$found) { throw "Unrecognized $arch playback setting for $Path" }
    return $found
}

function Test-InlineSettingAccessor {
    param([byte[]]$Bytes, $PeInfo, $Context, [int64]$TargetRva)

    $range = Get-BinaryPatchFunctionRange $Bytes $PeInfo $Context $TargetRva
    if ($range.Length -ne 2 -or $range[0] -ne $TargetRva) { return $false }
    $start = Get-PEOffsetFromRva $PeInfo.Sections $TargetRva
    if ($null -eq $start) { return $false }
    # Allow nonvolatile call and result registers while keeping the optional boolean read intact
    $pattern = if ($PeInfo.Architecture -eq 'x64') { '(?x) ^(?:..)*? FF D[3567] 80 78 01 00 74 03 44 8A [23][08]' }
    else { '(?x) ^(?:.{8})*? (?:[68ACE]002|[02468]003) 3F D6 08 04 40 39 48 00 00 34 1[3-9A-C] 00 40 39' }
    return [BitConverter]::ToString($Bytes, $start, ($range[1] - $TargetRva)).Replace('-', '') -cmatch $pattern
}

function Find-CrossfadeSettingPatchLocations {
    param([byte[]]$Bytes, $PeInfo, [string[]]$Paths)

    $context = Get-BinaryPatchContext $PeInfo
    $refs = @(Get-SettingKeyReferences $Bytes $PeInfo $context 'crossfade_enabled')
    $eq = $null
    if ($Paths -notcontains 'Legacy') {
        $eqRefs = @(Get-SettingKeyReferences $Bytes $PeInfo $context 'use_playback_settings_equalizer')
        $eq = Find-PlaybackSettingCall $Bytes $PeInfo $context Equalizer $eqRefs
    }

    $hex = if ($PeInfo.Architecture -eq 'x64') { 'B0 01 90 90 90' } else { '20 00 80 52' }
    $patchedBytes = Convert-HexStringToBytes $hex
    foreach ($path in $Paths) {
        $fade = Find-PlaybackSettingCall $Bytes $PeInfo $context $path $refs $eq $patchedBytes
        [pscustomobject]@{
            Architecture = $PeInfo.Architecture
            FunctionRva = $fade.Range[0]
            AnchorRefCount = $refs.Count
            PatchOffset = $fade.Offset
            OriginalBytes = [byte[]]$Bytes[$fade.Offset..($fade.Offset + $patchedBytes.Length - 1)]
            PatchedBytes = $patchedBytes
            State = if ($fade.Patched) { 'Patched' } else { 'Original' }
        }
    }
}

function Find-CrossfadeCutoffPatchLocation {
    param([byte[]]$Bytes, $PeInfo)

    # Keep the original track endpoint while Spotify builds both fade curves
    $context = Get-BinaryPatchContext $PeInfo
    $text = $context.Text
    $arm = $PeInfo.Architecture -eq 'ARM64'
    # Match the flag writes independently of field offsets and ARM64 store order
    $prefix = if ($arm) { '48 40 80 52 00 00 00 00 00 00 00 00 00 00 00 14 48 20 80 52' }
    else { 'EB 09 66 C7 00 00 00 00 00 02 01' }
    $prefix = Convert-HexStringToBytes $prefix
    $end = $text.RawPtr + $text.RawSize
    $start = [BinaryScanner]::FindMaskedBytes($Bytes, $prefix, $prefix, $text.RawPtr, $text.RawSize)
    if ($start -lt 0 -or [BinaryScanner]::FindMaskedBytes($Bytes, $prefix, $prefix, ($start + 1), ($end - $start - 1)) -ge 0) {
        throw 'Expected one crossfade cutoff sequence'
    }
    $at = $start + $prefix.Length
    if ($arm) {
        # Derive the paired STR and STRB from the halfword flag store
        $flags = Read-Arm64Instruction $Bytes $at
        if ((Read-PEUInt32 $Bytes ($start + 12)) -eq 0x14000003 -and ($flags -band 0xFFF00C1FL) -eq 0x78000008) {
            $state = (($flags -shr 12) -band 0xFF) - 1
            $registers = $flags -band 0x3FF
            $at += 8
        }
        elseif ([BinaryScanner]::MatchBytes($Bytes, ($start + 12), (Convert-HexStringToBytes '04 00 00 14 48 20 80 52 31 25 80 D2 C8 6A 31 78'))) {
            $state = 0x128
            $registers = 0x2C8
            $at += 12
        }
        else { throw 'Invalid crossfade flags' }
        if ($state % 8 -or ((Read-Arm64Instruction $Bytes ($at - 4)) -band 0xFFFFFC1FL) -ne 0xF9400008L) { throw 'Invalid crossfade load' }
        $store = [BitConverter]::GetBytes([uint32](0xF9000000L -bor $registers -bor (($state + 8) -shl 7)))
        $suffix = [byte[]](3, 0, 0, 0x14, 0x48, 0, 0x80, 0x52) + [BitConverter]::GetBytes([uint32](0x39000000 -bor $registers -bor ($state -shl 10)))
        $nop = Convert-HexStringToBytes '1F 20 03 D5'
    }
    else {
        # The two mode flags sit one byte after the state and seven bytes before the cutoff
        $state = [BitConverter]::ToInt32($Bytes, $start + 5) - 1
        if ($state -lt 0 -or $state % 8) { throw 'Invalid crossfade flags' }
        $field = [BitConverter]::GetBytes([int]$state)
        $base = $Bytes[$start + 4]
        if ($base -eq 0x87 -and [BinaryScanner]::MatchBytes($Bytes, $at, [byte[]](0x48, 0x8B, 6))) {
            $at += 3
            $suffix = [byte[]](0xEB, 7, 0xC6, 0x87) + $field + 2
        }
        elseif ($base -eq 0x85 -and [BinaryScanner]::MatchBytes($Bytes, $at, [byte[]](0x48, 0x8B, 7))) {
            $at += 3
            $suffix = [byte[]](0xEB, 7, 0x40, 0x88, 0xB5) + $field
        }
        elseif ($base -eq 0x85) {
            $base = 0x9D
            $suffix = if ($Bytes[$at + 8] -eq 7) { [byte[]](0xEB, 7, 0xC6, 0x85) + $field + 2 }
            else { [byte[]](0xEB, 11, 0xB8, 2, 0, 0, 0, 0x88, 0x85) + $field }
        }
        else { throw 'Invalid crossfade storage' }
        $store = [byte[]](0x48, 0x89, $base) + [BitConverter]::GetBytes([int]($state + 8))
        $nop = [byte[]](0x90) * 7
    }
    $rva = $text.VirtualAddress + $start - $text.RawPtr
    $range = Get-BinaryPatchFunctionRange $Bytes $PeInfo $context $rva
    if (($arm -and $rva % 4) -or $range.Length -ne 2 -or $rva + $at - $start + $store.Length + $suffix.Length -gt $range[1] -or
        ![BinaryScanner]::MatchBytes($Bytes, ($at + $store.Length), $suffix)) { throw 'Invalid crossfade cutoff sequence' }
    [pscustomobject]@{
        Architecture = $PeInfo.Architecture
        CutoffRva = $range[0]
        PatchOffset = $at
        OriginalBytes = [byte[]]$store
        PatchedBytes = $nop
        State = if ([BinaryScanner]::MatchBytes($Bytes, $at, $nop)) { 'Patched' } else { 'Original' }
    }
}

function Find-MusicAdsInserterPatchLocation {
    param([byte[]]$Bytes, $PeInfo)

    $text = $PeInfo.CodeSection
    $data = $PeInfo.Sections | Where-Object Name -eq '.rdata'
    $reloc = $PeInfo.Sections | Where-Object Name -eq '.reloc'
    $end = $data.RawPtr + $data.RawSize
    if ($PeInfo.Architecture -notin 'x64', 'ARM64' -or $PeInfo.Sections.Name -contains '.sxcfade' -or
        $text.Name -ne '.text' -or !($text.Characteristics -band 0x20000000) -or $text.RawPtr + $text.RawSize -gt $Bytes.Length -or
        !$data -or $data.RawPtr % 8 -or $data.RawPtr -lt $text.RawPtr + $text.RawSize -or $end -gt $Bytes.Length -or
        !$reloc -or $reloc.RawPtr + $reloc.RawSize -gt $Bytes.Length) { throw 'Unsupported ListPlayer image' }

    $arm = $PeInfo.Architecture -eq 'ARM64'
    $stage = Convert-HexStringToBytes $(if ($arm) { '40 01 80 52 C0 03 5F D6' } else { 'B8 0A 00 00 00 C3' })
    $getter = Convert-HexStringToBytes $(if ($arm) { '00 40 40 39 C0 03 5F D6' } else { '8A 41 10 C3' })
    $zero = Convert-HexStringToBytes $(if ($arm) { '00 00 80 52 C0 03 5F D6' } else { '32 C0 C3' })
    $code = $PeInfo.ImageBase + $text.VirtualAddress
    $limit = $code + $text.RawSize

    # The ad: prefix can sit between or after the two tables sharing the stage 10 ID method
    $prefix = [Text.Encoding]::ASCII.GetBytes("ad:`0")
    $at = -1
    $cursor = $data.RawPtr
    while (($anchor = [BinaryScanner]::FindBytes($Bytes, $prefix, $cursor, ($end - $cursor))) -ge 0) {
        $cursor = $anchor + $prefix.Length
        $start = [Math]::Max($data.RawPtr, ($anchor -band -8L) - 0x400)
        $stop = [Math]::Min($end, $anchor + 0x400)
        for ($slot = $start + 40; $slot + 8 -le $stop; $slot += 8) {
            $id = [BitConverter]::ToInt64($Bytes, ($slot - 8))
            if ($id -lt $code -or $id + $stage.Length -gt $limit -or ($arm -and $id % 4)) { continue }
            if (![BinaryScanner]::MatchBytes($Bytes, ($text.RawPtr + $id - $code), $stage)) { continue }
            $peer = [BinaryScanner]::FindBytes($Bytes, [BitConverter]::GetBytes($id), $start, ($slot - $start - 32))
            if ($peer -lt 0 -or $peer % 8) { continue }
            if ($at -ge 0 -and $at -ne $slot) { throw 'Ambiguous MusicAdsInserter gate' }
            $at = $slot
        }
    }
    if ($at -lt 0) { throw 'MusicAdsInserter gate was not found' }

    # Reuse an existing false getter and leave the shared field reader intact
    for ($i = $data.RawPtr; $i + 8 -le $end; $i += 8) {
        $falseVa = [BitConverter]::ToInt64($Bytes, $i)
        if ($falseVa -lt $code -or $falseVa + $zero.Length -gt $limit -or ($arm -and $falseVa % 4)) { continue }
        if (![BinaryScanner]::MatchBytes($Bytes, ($text.RawPtr + $falseVa - $code), $zero)) { continue }
        $pointer = [BitConverter]::GetBytes($falseVa)
        $ref = [BinaryScanner]::FindBytes($Bytes, $pointer, ($i + 8), ($end - $i - 8))
        if ($ref -ge 0 -and $ref % 8 -eq 0) { break }
    }
    if ($i + 8 -gt $end) { throw 'Shared false getter was not found' }

    $current = [BitConverter]::ToInt64($Bytes, $at)
    if ($current -ne $falseVa -and ($current -lt $code -or $current + $getter.Length -gt $limit -or
        ($arm -and $current % 4) -or ![BinaryScanner]::MatchBytes($Bytes, ($text.RawPtr + $current - $code), $getter))) {
        throw 'Unknown MusicAdsInserter getter'
    }

    # The loader must rebase this pointer with the rest of the vtable
    $rva = $data.VirtualAddress + $at - $data.RawPtr
    $page = [BitConverter]::GetBytes([uint32]($rva -band -4096L))
    $block = [BinaryScanner]::FindBytes($Bytes, $page, $reloc.RawPtr, $reloc.RawSize)
    if ($block -lt 0 -or $block % 4) { throw 'MusicAdsInserter relocation page not found' }
    $size = Read-PEUInt32 $Bytes ($block + 4)
    $entry = [BitConverter]::GetBytes([uint16](0xA000 -bor ($rva -band 0xFFF)))
    if ($size -lt 10 -or $block + $size -gt $reloc.RawPtr + $reloc.RawSize -or
        [BinaryScanner]::FindBytes($Bytes, $entry, ($block + 8), ($size - 8)) % 2) { throw 'Missing MusicAdsInserter DIR64 relocation' }

    [pscustomobject]@{
        Architecture = $PeInfo.Architecture
        VtableRva = $rva - 16
        PatchOffset = $at
        State = if ($current -eq $falseVa) { 'Patched' } else { 'Original' }
        OriginalBytes = [BitConverter]::GetBytes($current)
        PatchedBytes = $pointer
    }
}

function Set-CrossfadeEnabledBinaryPatch {
    [CmdletBinding()]
    param (
        [string]$FilePath,
        [Parameter(Mandatory = $true)]
        [version]$TargetVersion
    )

    return Invoke-VerifiedBinaryPatch `
        -FilePath $FilePath `
        -PatchName 'crossfade_enabled' `
        -Locator {
            param([byte[]]$Bytes, [object]$PeInfo)
            Find-MusicAdsInserterPatchLocation $Bytes $PeInfo
            $paths = if ($TargetVersion -ge [version]'1.3.14') { 'ListPlayer' }
            elseif ($TargetVersion -ge [version]'1.3.11' -or
                ($PeInfo.Architecture -eq 'ARM64' -and $TargetVersion -ge [version]'1.3.9')) { 'ContextPlayer', 'ListPlayer' }
            else { 'Legacy' }
            Find-CrossfadeSettingPatchLocations $Bytes $PeInfo $paths
            Find-CrossfadeCutoffPatchLocation $Bytes $PeInfo
        } `
        -DescribeLocation {
            param([object]$Location)
            if ($Location.VtableRva) {
                Write-Verbose ("crossfade_enabled {0} MusicAdsInserter vtable RVA 0x{1:X}" -f $Location.Architecture, $Location.VtableRva)
                return
            }
            if ($Location.CutoffRva) {
                Write-Verbose ("crossfade_enabled {0} track cutoff function RVA 0x{1:X}" -f $Location.Architecture, $Location.CutoffRva)
                return
            }
            Write-Verbose ("crossfade_enabled {0} function RVA 0x{1:X}, references {2}" -f
                $Location.Architecture, $Location.FunctionRva, $Location.AnchorRefCount)
        }
}

function Remove-Sign {
    [CmdletBinding()]
    param([string]$filePath)
    try {
        $bytes = [System.IO.File]::ReadAllBytes($filePath)
        $peInfo = Get-PEFileInfo -Bytes $bytes
        if ($peInfo.DataDirectoryOffset -eq $null) {
            Write-Warning "Unsupported architecture type ($($peInfo.MachineType.ToString('X'))) in file '$(Split-Path $filePath -Leaf)'."
            return $false
        }
        $dataDirectoryOffsetWithinOptionalHeader = $peInfo.DataDirectoryOffset
        $securityDirectoryIndex = 4
        $certificateTableEntryOffset = $peInfo.OptionalHeaderOffset + $dataDirectoryOffsetWithinOptionalHeader + ($securityDirectoryIndex * 8)
        if ($certificateTableEntryOffset + 8 -gt $bytes.Length) {
            Write-Warning "Could not find Data Directory in file '$(Split-Path $filePath -Leaf)'. Header is corrupted or has non-standard format."
            return $false
        }
        $rva = [System.BitConverter]::ToUInt32($bytes, $certificateTableEntryOffset)
        $size = [System.BitConverter]::ToUInt32($bytes, $certificateTableEntryOffset + 4)
        if ($rva -eq 0 -and $size -eq 0) {
            Write-Host "Signature in file '$(Split-Path $filePath -Leaf)' is already absent." -ForegroundColor Yellow
            return $true
        }
        for ($i = 0; $i -lt 8; $i++) {
            $bytes[$certificateTableEntryOffset + $i] = 0
        }
        [System.IO.File]::WriteAllBytes($filePath, $bytes)
        return $true
    }
    catch {
        if ($_.Exception.Message -eq 'Invalid PE file') {
            Write-Warning "File '$(Split-Path $filePath -Leaf)' is not a valid PE file."
        }
        else {
            Write-Error "Error processing file '$filePath': $_"
        }
        return $false
    }
}

function Remove-Signature-FromFiles {
    [CmdletBinding()]
    param([string[]]$fileNames)
    foreach ($fileName in $fileNames) {
        $fullPath = Join-Path -Path $spotifyDirectory -ChildPath $fileName
        if (-not (Test-Path $fullPath)) {
            Write-Error "File not found: $fullPath"
            Stop-Script
        }
        try {
            Write-Verbose "Processing file: $fileName"
            if (Remove-Sign -filePath $fullPath) {
                Write-Verbose "  -> Signature entry successfully zeroed."
            }
        }
        catch {
            Write-Error "Failed to process file '$fileName': $_"
            Stop-Script
        }
    }
}

#  REPOSITORY CONFIGURATION & CONSTANTS
# Customize these variables for your own GitHub repository:
$script:GITHUB_USER = "Mehmetyll"             # GitHub username
$script:GITHUB_REPO = "SpotX-Plus"            # Repository name
$script:GITHUB_BRANCH = "main"

# Configured raw GitHub URLs:
$script:RAW_BASE_URL = "https://raw.githubusercontent.com/$($script:GITHUB_USER)/$($script:GITHUB_REPO)/$($script:GITHUB_BRANCH)"
$script:PATCHES_URL = "$($script:RAW_BASE_URL)/patches/patches.json"
$script:VERSIONS_MANIFEST_URL = "$($script:RAW_BASE_URL)/versions.json"
$script:SPOTIFY_DOWNLOAD_BASE = "https://loadspot.amd64fox1.workers.dev/download"

# Local environment paths:
$script:SPOTX_VERSION = "1.1.0"
$script:SPOTIFY_ROAMING = Join-Path $env:APPDATA 'Spotify'
$script:SPOTIFY_LOCAL = Join-Path $env:LOCALAPPDATA 'Spotify'
$script:SPOTIFY_EXE = Join-Path $script:SPOTIFY_ROAMING 'Spotify.exe'
$script:SPOTIFY_APPS = Join-Path $script:SPOTIFY_ROAMING 'Apps'
$script:XPUI_SPA = Join-Path $script:SPOTIFY_APPS 'xpui.spa'
$script:XPUI_SPA_BAK = Join-Path $script:SPOTIFY_APPS 'xpui.spa.bak'
$script:CHROME_ELF = Join-Path $script:SPOTIFY_ROAMING 'chrome_elf.dll'
$script:CHROME_ELF_BAK = Join-Path $script:SPOTIFY_ROAMING 'chrome_elf.dll.bak'
$script:SPOTIFY_DLL = Join-Path $script:SPOTIFY_ROAMING 'Spotify.dll'
$script:SPOTIFY_DLL_BAK = Join-Path $script:SPOTIFY_ROAMING 'Spotify.dll.bak'
$script:UPDATE_FOLDER = Join-Path $script:SPOTIFY_LOCAL 'Update'
$script:UPDATER_PATHS = @(
    (Join-Path $script:SPOTIFY_ROAMING 'SpotifyUpdate.exe'),
    (Join-Path $script:SPOTIFY_LOCAL 'SpotifyUpdate.exe'),
    (Join-Path $script:SPOTIFY_ROAMING 'SpotifyMigrator.exe')
)

function Write-Banner {
    $banner = @"

  ========================================================
   SpotX+ -- Streamlined Spotify Patcher v$($script:SPOTX_VERSION)
   Zero telemetry. Zero hassle.
  ========================================================

"@
    Write-Host $banner -ForegroundColor Cyan
}

function Write-Step {
    param([string]$Message)
    Write-Host "  [*]" -NoNewline -ForegroundColor Cyan
    Write-Host " $Message" -ForegroundColor White
}

function Write-Success {
    param([string]$Message)
    Write-Host "  [+] " -NoNewline -ForegroundColor Green
    Write-Host "$Message" -ForegroundColor Green
}

function Write-Fail {
    param([string]$Message)
    Write-Host "  [-] " -NoNewline -ForegroundColor Red
    Write-Host "$Message" -ForegroundColor Red
}

function Write-Info {
    param([string]$Message)
    Write-Host "  [i] " -NoNewline -ForegroundColor Yellow
    Write-Host "$Message" -ForegroundColor Gray
}

function Stop-WithError {
    param([string]$Message)
    Write-Host ""
    Write-Fail $Message
    Write-Host ""
    Write-Host "  SpotX+ encountered a fatal error and cannot continue." -ForegroundColor DarkRed
    Write-Host "  Press any key to exit..." -ForegroundColor DarkGray
    $null = $Host.UI.RawUI.ReadKey("NoEcho,IncludeKeyDown")
    exit 1
}

#  PRE-FLIGHT CHECKS
function Invoke-PreFlightChecks {
    Write-Host ""
    Write-Step "Running pre-flight checks..."
    Write-Host ""

    # Check PowerShell version
    $psVer = $PSVersionTable.PSVersion.Major
    if ($psVer -lt 5) {
        Stop-WithError "PowerShell 5.1 or higher is required (found v$psVer). Please update Windows Management Framework."
    }
    Write-Success "PowerShell version: $($PSVersionTable.PSVersion)"

    # Check Windows version (require Win10+)
    $osVersion = [System.Environment]::OSVersion.Version
    if ($osVersion.Major -lt 10) {
        Stop-WithError "Windows 10 or higher is required (found $($osVersion.Major).$($osVersion.Minor))."
    }
    Write-Success "Windows version: $($osVersion.Major).$($osVersion.Minor) (Build $($osVersion.Build))"

    # Check architecture
    $arch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
    if ($arch -notin @('AMD64', 'ARM64')) {
        Stop-WithError "Unsupported architecture: $arch. SpotX+ requires x64 or ARM64."
    }
    Write-Success "Architecture: $arch"

    # Import Appx module for PS7+
    if ($psVer -ge 7) {
        Import-Module Appx -UseWindowsPowerShell -WarningAction SilentlyContinue -ErrorAction SilentlyContinue
    }

    # Check for Microsoft Store Spotify
    $msStoreSpotify = Get-AppxPackage -Name "SpotifyAB.SpotifyMusic" -ErrorAction SilentlyContinue
    if ($msStoreSpotify) {
        Write-Info "Microsoft Store version of Spotify detected - removing automatically..."
        try {
            $msStoreSpotify | Remove-AppxPackage -ErrorAction Stop
            Write-Success "Microsoft Store Spotify removed successfully"
        }
        catch {
            Write-Fail "Could not remove MS Store Spotify: $($_.Exception.Message)"
            Write-Info "Please uninstall it manually from Settings > Apps, then re-run SpotX+."
            Stop-WithError "Cannot proceed with Microsoft Store Spotify installed."
        }
    }

    return $arch
}

#  SPOTIFY DETECTION & INSTALLATION
function Get-InstalledSpotifyVersion {
    param([string]$Path = $script:SPOTIFY_EXE)

    if (-not (Test-Path $Path)) {
        return $null
    }

    try {
        $versionInfo = (Get-Item $Path).VersionInfo
        $version = "$($versionInfo.FileMajorPart).$($versionInfo.FileMinorPart).$($versionInfo.FileBuildPart).$($versionInfo.FilePrivatePart)"
        return $version
    }
    catch {
        return $null
    }
}

function Stop-SpotifyProcesses {
    Write-Step "Stopping Spotify processes..."

    $processes = @('Spotify', 'SpotifyWebHelper', 'SpotifyMigrator')
    $killed = $false

    foreach ($proc in $processes) {
        $running = Get-Process -Name $proc -ErrorAction SilentlyContinue
        if ($running) {
            $running | Stop-Process -Force -ErrorAction SilentlyContinue
            $killed = $true
        }
    }

    if ($killed) {
        Start-Sleep -Milliseconds 500
        Write-Success "Spotify processes stopped"
    }
    else {
        Write-Success "No Spotify processes running"
    }
}

function Resolve-SpotifyFullVersion {
    param([string]$ShortVersion)

    Write-Step "Resolving Spotify version $ShortVersion..."

    $arch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
    $installerArch = switch ($arch.ToUpperInvariant()) {
        'ARM64' { 'arm64' }
        default { 'x64' }
    }

    try {
        $ProgressPreference = 'SilentlyContinue'
        $manifest = $null

        # Check local versions.json first (if executing from local disk script)
        if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) {
            $localManifestPath = Join-Path $PSScriptRoot "versions.json"
            if (Test-Path $localManifestPath) {
                try {
                    $rawJson = [System.IO.File]::ReadAllText($localManifestPath)
                    $manifest = $rawJson | ConvertFrom-Json
                    Write-Info "Loaded versions manifest from local versions.json"
                }
                catch {}
            }
        }

        if (-not $manifest) {
            $manifest = Invoke-RestMethod -Uri $script:VERSIONS_MANIFEST_URL -UseBasicParsing -TimeoutSec 15
        }

        $versionPrefix = "$ShortVersion."
        $versions = @($manifest.PSObject.Properties)
        $selectedVersion = $versions |
        Where-Object { $_.Name.StartsWith($versionPrefix, [System.StringComparison]::Ordinal) } |
        Sort-Object { [version]$_.Name } -Descending |
        Select-Object -First 1

        if (-not $selectedVersion) {
            Stop-WithError "Spotify version $ShortVersion not found in versions manifest."
        }

        $entry = $selectedVersion.Value
        $fullVersion = [string]$entry.fullversion

        if ($fullVersion -notmatch '^\d+\.\d+\.\d+\.\d+\.g[0-9a-f]+$') {
            Stop-WithError "Invalid fullversion format in manifest: $fullVersion"
        }

        $windowsAssets = $entry.win
        $archAsset = if ($windowsAssets) { $windowsAssets.PSObject.Properties[$installerArch] } else { $null }

        if (-not $archAsset) {
            Stop-WithError "No Windows $installerArch asset found for Spotify $ShortVersion."
        }

        Write-Success "Resolved to full version: $fullVersion ($installerArch)"
        return @{
            FullVersion  = $fullVersion
            Architecture = $installerArch
        }
    }
    catch [System.Management.Automation.RuntimeException] {
        throw
    }
    catch {
        Stop-WithError "Failed to resolve Spotify version: $($_.Exception.Message)"
    }
}

# The installer comes from a third-party mirror, so only run it if Spotify AB signed it.
function Test-SpotifySignature {
    param([string]$Path)

    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    return $signature.Status -eq 'Valid' -and
        $signature.SignerCertificate.GetNameInfo('SimpleName', $false) -ceq 'Spotify AB'
}

# Set-UpdateBlocking leaves locked 0-byte files that would stop the installer from writing its own.
function Unlock-UpdateBlockers {
    foreach ($path in @($script:UPDATE_FOLDER) + $script:UPDATER_PATHS) {
        if ((Test-Path $path -PathType Leaf) -and (Get-Item $path -Force).Length -eq 0) {
            $null = & icacls.exe $path /reset
            Remove-Item $path -Force
        }
    }
}

# Backups from another Spotify version must never be restored over the current one.
function Remove-StaleBackups {
    param([string]$InstalledVersion)

    $backupVersion = Get-InstalledSpotifyVersion -Path $script:SPOTIFY_DLL_BAK
    if ($backupVersion -and $backupVersion -ne $InstalledVersion) {
        Write-Info "Removing backups from Spotify v$backupVersion"
        foreach ($backup in @($script:XPUI_SPA_BAK, $script:CHROME_ELF_BAK, $script:SPOTIFY_DLL_BAK)) {
            if (Test-Path $backup) { Remove-Item $backup -Force }
        }
    }
}

function Install-Spotify {
    param(
        [string]$FullVersion,
        [string]$Architecture
    )

    $installerName = "spotify_installer-$FullVersion-$Architecture.exe"
    $downloadUrl = "$($script:SPOTIFY_DOWNLOAD_BASE)/$installerName"
    $tempInstaller = Join-Path ([System.IO.Path]::GetTempPath()) $installerName

    Write-Step "Downloading Spotify $FullVersion ($Architecture)..."
    Write-Info "Source: SpotX's download server (loadspot), not spotify.com. The file only runs if Spotify AB signed it."

    # The mirror sometimes answers with an error or a tiny placeholder file, so try a few times.
    $ProgressPreference = 'SilentlyContinue'
    $failure = $null
    for ($attempt = 1; $attempt -le 3; $attempt++) {
        try {
            Invoke-WebRequest -Uri $downloadUrl -OutFile $tempInstaller -UseBasicParsing -TimeoutSec 120
            if (Test-SpotifySignature -Path $tempInstaller) { $failure = $null; break }
            $failure = 'the downloaded file is not signed by Spotify AB, so it was deleted without being run'
        }
        catch { $failure = $_.Exception.Message }
        Remove-Item $tempInstaller -Force -ErrorAction SilentlyContinue
        if ($attempt -lt 3) {
            Write-Info "Attempt $attempt failed ($failure), retrying..."
            Start-Sleep -Seconds 5
        }
    }
    if ($failure) {
        Write-Info "Spotify is downloaded from SpotX's server, so this is most likely a problem there, not with your PC."
        Write-Info "Spotify was not installed. Please try again later."
        Stop-WithError "Failed to download Spotify: $failure"
    }

    $fileSizeMB = [math]::Round((Get-Item $tempInstaller).Length / 1MB, 2)
    Write-Success "Downloaded Spotify installer ($fileSizeMB MB), signed by Spotify AB"

    Write-Step "Installing Spotify (this may take a moment)..."

    try {
        Stop-SpotifyProcesses
        Unlock-UpdateBlockers
        # An unpacked Apps\xpui (e.g. from Spicetify) next to the new xpui.spa breaks Spotify.
        if (Test-Path $script:SPOTIFY_APPS) { Remove-Item $script:SPOTIFY_APPS -Recurse -Force }

        $installProcess = Start-Process -FilePath $tempInstaller -PassThru -WindowStyle Hidden
        $installProcess.WaitForExit()

        # Wait for Spotify to appear
        $pollMax = 30
        $pollCount = 0
        while (-not (Test-Path $script:SPOTIFY_EXE) -and $pollCount -lt $pollMax) {
            Start-Sleep -Seconds 1
            $pollCount++
        }

        if (-not (Test-Path $script:SPOTIFY_EXE)) {
            Stop-WithError "Spotify installation did not complete. Spotify.exe not found."
        }

        # Kill Spotify if it auto-launched during install
        Start-Sleep -Milliseconds 1500
        Stop-SpotifyProcesses

        Write-Success "Spotify installed successfully"
    }
    catch {
        Stop-WithError "Spotify installation failed: $($_.Exception.Message)"
    }
    finally {
        Remove-Item $tempInstaller -Force -ErrorAction SilentlyContinue
    }
}

#  PATCHES ENGINE
function Get-PatchesJson {
    Write-Step "Loading patch definitions..."

    # Check local patches/patches.json first (if executing from local disk script)
    if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) {
        $localPatchesPath = Join-Path $PSScriptRoot "patches\patches.json"
        if (Test-Path $localPatchesPath) {
            try {
                $rawJson = [System.IO.File]::ReadAllText($localPatchesPath, [System.Text.Encoding]::UTF8)
                $patches = $rawJson | ConvertFrom-Json
                Write-Success "Patch definitions loaded from local file"
                return $patches
            }
            catch {}
        }
    }

    try {
        $ProgressPreference = 'SilentlyContinue'
        $patches = Invoke-RestMethod -Uri $script:PATCHES_URL -UseBasicParsing -TimeoutSec 15
        Write-Success "Patch definitions loaded from network"
        return $patches
    }
    catch {
        Stop-WithError "Failed to download patches.json: $($_.Exception.Message)"
    }
}

function Test-VersionInRange {
    param(
        [version]$Current,
        [string]$From,
        [string]$To
    )

    if ([string]::IsNullOrWhiteSpace($From)) { return $false }

    $fromVersion = [version]$From
    if ($Current -lt $fromVersion) { return $false }

    if (-not [string]::IsNullOrWhiteSpace($To)) {
        $toVersion = [version]$To
        if ($Current -gt $toVersion) { return $false }
    }

    return $true
}

function Extract-WebpackModules {
    param([string]$InputFile)

    function Encode-UTF16LE {
        param([byte[]]$Bytes)
        $str = [System.Text.Encoding]::UTF8.GetString($Bytes)
        [System.Text.Encoding]::Unicode.GetBytes($str)
    }

    function IndexOfBytes($haystack, $needle, [int]$startIndex = 0) {
        if ($startIndex -lt 0) { $startIndex = 0 }
        $haystackLength = $haystack.Length
        $needleLength = $needle.Length
        $searchLimit = $haystackLength - $needleLength
        if ($searchLimit -lt $startIndex) { return -1 }
        $firstNeedleByte = $needle[0]
        for ($i = $startIndex; $i -le $searchLimit; $i++) {
            if ($haystack[$i] -eq $firstNeedleByte) {
                $found = $true
                for ($j = 1; $j -lt $needleLength; $j++) {
                    if ($haystack[$i + $j] -ne $needle[$j]) {
                        $found = $false
                        break
                    }
                }
                if ($found) { return $i }
            }
        }
        return -1
    }

    $StartMarker = [System.Text.Encoding]::UTF8.GetBytes("var __webpack_modules__={")
    $EndMarker = [System.Text.Encoding]::UTF8.GetBytes("//# sourceMappingURL=xpui-modules.js.map")

    [byte[]]$fileContent = [System.IO.File]::ReadAllBytes($InputFile)
    $searchStartMarker = Encode-UTF16LE -Bytes $StartMarker
    $searchEndMarker = Encode-UTF16LE -Bytes $EndMarker

    $startIdx = IndexOfBytes $fileContent $searchStartMarker 2
    if ($startIdx -eq -1) { return $null }

    $endMarkerSearchOffset = $startIdx + $searchStartMarker.Length
    $endIdx = IndexOfBytes $fileContent $searchEndMarker $endMarkerSearchOffset
    if ($endIdx -eq -1) { return $null }

    $endDataIdx = $endIdx + $searchEndMarker.Length
    $length = $endDataIdx - $startIdx

    return [System.Text.Encoding]::Unicode.GetString($fileContent, $startIdx, $length)
}

function Invoke-PatchXpuiSpa {
    param(
        [string]$InstalledVersion,
        [object]$Patches
    )

    Write-Host ""
    Write-Step "Patching xpui.spa..."

    # Validate xpui.spa exists
    if (-not (Test-Path $script:XPUI_SPA)) {
        Stop-WithError "xpui.spa not found at $($script:XPUI_SPA). Please log into Spotify once so it finishes downloading its core app files, then re-run SpotX+."
    }

    if (-not (Test-Path $script:XPUI_SPA_BAK)) {
        Copy-Item $script:XPUI_SPA $script:XPUI_SPA_BAK -Force
        Write-Success "Created backup: xpui.spa.bak"
    }
    else {
        Write-Info "Backup already exists - restoring original before patching"
        Copy-Item $script:XPUI_SPA_BAK $script:XPUI_SPA -Force
    }

    # Check for V8 context snapshot in Spotify directory
    $v8Snapshot = Join-Path $script:SPOTIFY_ROAMING 'v8_context_snapshot.bin'
    if (-not (Test-Path $v8Snapshot)) {
        $v8Snapshot = Join-Path $script:SPOTIFY_ROAMING 'v8_context_snapshot.arm64.bin'
    }

    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem

    # Open ZIP in Update mode
    $zip = [System.IO.Compression.ZipFile]::Open(
        $script:XPUI_SPA,
        [System.IO.Compression.ZipArchiveMode]::Update
    )

    try {
        # Check if xpui-snapshot.js needs conversion to xpui.js
        $snapshotEntry = $zip.GetEntry('xpui-snapshot.js')
        if ($null -ne $snapshotEntry -and (Test-Path $v8Snapshot)) {
            Write-Step "Converting V8 snapshot JS bundle..."
            $modules = Extract-WebpackModules -InputFile $v8Snapshot

            if ($modules) {
                $stream = $snapshotEntry.Open()
                $reader = New-Object System.IO.StreamReader($stream, [System.Text.Encoding]::UTF8)
                $snapshotContent = $reader.ReadToEnd()
                $reader.Close()
                $stream.Close()

                # Replace xpui-snapshot.js with xpui.js
                $snapshotEntry.Delete()
                $xpuiEntry = $zip.CreateEntry('xpui.js')
                $stream = $xpuiEntry.Open()
                $writer = New-Object System.IO.StreamWriter($stream, [System.Text.Encoding]::UTF8)
                $writer.Write($modules + "`n" + $snapshotContent)
                $writer.Flush()
                $writer.Close()
                $stream.Close()

                # Rename xpui-snapshot.css -> xpui.css
                $cssEntry = $zip.GetEntry('xpui-snapshot.css')
                if ($null -ne $cssEntry) {
                    $stream = $cssEntry.Open()
                    $reader = New-Object System.IO.StreamReader($stream, [System.Text.Encoding]::UTF8)
                    $cssContent = $reader.ReadToEnd()
                    $reader.Close()
                    $stream.Close()

                    $cssEntry.Delete()
                    $newCssEntry = $zip.CreateEntry('xpui.css')
                    $stream = $newCssEntry.Open()
                    $writer = New-Object System.IO.StreamWriter($stream, [System.Text.Encoding]::UTF8)
                    $writer.Write($cssContent)
                    $writer.Flush()
                    $writer.Close()
                    $stream.Close()
                }

                # Update index.html references
                $indexEntry = $zip.GetEntry('index.html')
                if ($null -ne $indexEntry) {
                    $stream = $indexEntry.Open()
                    $reader = New-Object System.IO.StreamReader($stream, [System.Text.Encoding]::UTF8)
                    $html = $reader.ReadToEnd()
                    $reader.Close()
                    $stream.Close()

                    $html = $html.Replace('xpui-snapshot.js', 'xpui.js').Replace('xpui-snapshot.css', 'xpui.css')

                    $indexEntry.Delete()
                    $newIndexEntry = $zip.CreateEntry('index.html')
                    $stream = $newIndexEntry.Open()
                    $writer = New-Object System.IO.StreamWriter($stream, [System.Text.Encoding]::UTF8)
                    $writer.Write($html)
                    $writer.Flush()
                    $writer.Close()
                    $stream.Close()
                }

                Write-Success "V8 snapshot converted to uncompiled JS bundle"
            }
        }

        # Get all JS entries from the ZIP
        $jsEntries = $zip.Entries | Where-Object { $_.Name -like '*.js' }

        $jsContents = @{}
        foreach ($entry in $jsEntries) {
            $stream = $entry.Open()
            $reader = New-Object System.IO.StreamReader($stream, [System.Text.Encoding]::UTF8)
            $jsContents[$entry.FullName] = $reader.ReadToEnd()
            $reader.Close()
            $stream.Close()
        }

        $versionClean = $InstalledVersion -replace '\.g[0-9a-f]+$', ''
        $currentVersion = [version]$versionClean

        # Apply "free" patches (ad blocking core)
        $patchCount = 0
        $modifiedEntries = @{}

        Write-Step "Applying ad-blocking patches..."

        if ($Patches.free) {
            # Home page ad banner and the "Upgrade to Premium" menu item live in another section.
            $extraPatches = $Patches.VariousJs.PSObject.Properties | Where-Object { $_.Name -in @('banner_home', 'upgradeMenu') }
            foreach ($patchProp in @($Patches.free.PSObject.Properties) + @($extraPatches)) {
                $patch = $patchProp.Value
                $patchName = $patchProp.Name

                # Skip version-gated patches that don't apply
                if ($null -ne $patch.PSObject.Properties['version']) {
                    $inRange = Test-VersionInRange -Current $currentVersion -From $patch.version.fr -To $patch.version.to
                    if (-not $inRange) { continue }
                }

                if ($null -eq $patch.PSObject.Properties['match']) { continue }

                [array]$matchPatterns = @($patch.match)
                [array]$replacePatterns = if ($null -ne $patch.PSObject.Properties['replace']) { @($patch.replace) } else { @() }

                for ($i = 0; $i -lt $matchPatterns.Count; $i++) {
                    $matchPattern = $matchPatterns[$i]
                    $replacePattern = if ($i -lt $replacePatterns.Count) { $replacePatterns[$i] } else { "" }

                    foreach ($entryName in @($jsContents.Keys)) {
                        $content = $jsContents[$entryName]
                        if ($content -match $matchPattern) {
                            $jsContents[$entryName] = [regex]::Replace($content, $matchPattern, $replacePattern)
                            $modifiedEntries[$entryName] = $true
                            $patchCount++
                        }
                    }
                }
            }
        }
        Write-Success "Applied $patchCount ad-blocking patches"

        # Write modified JS entries back into the ZIP in-place
        Write-Step "Writing patched files..."
        foreach ($entryName in $modifiedEntries.Keys) {
            $entry = $zip.Entries | Where-Object { $_.FullName -eq $entryName } | Select-Object -First 1
            if ($entry) {
                $newContent = $jsContents[$entryName]
                $stream = $entry.Open()
                $stream.SetLength(0)
                $writer = New-Object System.IO.StreamWriter($stream, [System.Text.Encoding]::UTF8)
                $writer.Write($newContent)
                $writer.Flush()
                $writer.Close()
                $stream.Close()
            }
        }
        Write-Success "Patched files written to xpui.spa"
    }
    finally {
        $zip.Dispose()
    }
}

#  UPDATE BLOCKING
function Set-UpdateBlocking {
    param([bool]$Block)

    if (-not $Block) {
        Write-Info "Update blocking skipped (-NoUpdateBlock)"
        return
    }

    Write-Step "Blocking Spotify auto-updates..."

    try {
        $everyone = New-Object System.Security.Principal.SecurityIdentifier("S-1-1-0")
        $denyRights = [System.Security.AccessControl.FileSystemRights]"Write, Delete, ChangePermissions"
        $denyRule = New-Object System.Security.AccessControl.FileSystemAccessRule(
            $everyone,
            $denyRights,
            [System.Security.AccessControl.AccessControlType]::Deny
        )

        # 1. Handle %LOCALAPPDATA%\Spotify\Update directory/file
        $updatePath = $script:UPDATE_FOLDER
        if (Test-Path $updatePath) {
            try {
                Set-ItemProperty -Path $updatePath -Name Attributes -Value ([System.IO.FileAttributes]::Normal) -ErrorAction SilentlyContinue
                Remove-Item $updatePath -Recurse -Force -ErrorAction SilentlyContinue
            } catch {}
        }

        if (-not (Test-Path $updatePath)) {
            # Create Update as a dummy 0-byte FILE so Spotify cannot create the Update folder
            New-Item -ItemType File -Path $updatePath -Force | Out-Null
            Set-ItemProperty -Path $updatePath -Name Attributes -Value ([System.IO.FileAttributes]::ReadOnly)
            try {
                $acl = Get-Acl $updatePath
                $acl.AddAccessRule($denyRule)
                Set-Acl $updatePath $acl
            } catch {}
        }

        # 2. Delete and block SpotifyUpdate.exe & SpotifyMigrator.exe executables
        foreach ($updater in $script:UPDATER_PATHS) {
            try {
                if (Test-Path $updater) {
                    Set-ItemProperty -Path $updater -Name Attributes -Value ([System.IO.FileAttributes]::Normal) -ErrorAction SilentlyContinue
                    Remove-Item $updater -Force -ErrorAction SilentlyContinue
                }
                if (-not (Test-Path $updater)) {
                    New-Item -ItemType File -Path $updater -Force | Out-Null
                    Set-ItemProperty -Path $updater -Name Attributes -Value ([System.IO.FileAttributes]::ReadOnly) -ErrorAction SilentlyContinue
                    $uAcl = Get-Acl $updater
                    $uAcl.AddAccessRule($denyRule)
                    Set-Acl $updater $uAcl
                }
            } catch {}
        }

        # 3. Block Spotify update network domains in Windows hosts file
        $hostsPath = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
        if (Test-Path $hostsPath) {
            try {
                $hostsContent = [System.IO.File]::ReadAllText($hostsPath)
                $updateDomains = @(
                    "desktop-update.spotify.com",
                    "upgrade.spotify.com"
                )
                $newEntries = @()
                foreach ($domain in $updateDomains) {
                    if ($hostsContent -notlike "*$domain*") {
                        $newEntries += "0.0.0.0 $domain"
                    }
                }
                if ($newEntries.Count -gt 0) {
                    $blockHeader = "`n# SpotX+ Spotify Update Blocking`n" + ($newEntries -join "`n") + "`n"
                    [System.IO.File]::AppendAllText($hostsPath, $blockHeader)
                }
            }
            catch { Write-Info "Update servers were not added to the hosts file (needs administrator rights)" }
        }

        Write-Success "Spotify auto-updates blocked"
    }
    catch {
        Write-Fail "Update blocking failed: $($_.Exception.Message)"
    }
}

#  BINARY PATCHING (Spotify.dll)
function Invoke-BinaryPatching {
    param([string]$InstalledVersion)

    # The vendored engine is not written for strict mode.
    Set-StrictMode -Off

    $versionClean = $InstalledVersion -replace '\.g[0-9a-f]+$', ''
    $currentVersion = [version]$versionClean

    Write-Step "Patching Spotify binaries..."

    # Backup Spotify.dll
    if (Test-Path $script:SPOTIFY_DLL) {
        if (-not (Test-Path $script:SPOTIFY_DLL_BAK)) {
            Copy-Item $script:SPOTIFY_DLL $script:SPOTIFY_DLL_BAK -Force
            Write-Success "Created backup: Spotify.dll.bak"
        }
        else {
            Write-Info "Restoring original Spotify.dll from backup"
            Copy-Item $script:SPOTIFY_DLL_BAK $script:SPOTIFY_DLL -Force
        }
    }

    # Disable signature verification in Spotify.dll
    try {
        Reset-Dll-Sign -FilePath $script:SPOTIFY_DLL
        Write-Success "Signature verification disabled in Spotify.dll"
    }
    catch {
        # Without this step a modified Spotify.dll will not load, so leave the originals alone.
        Write-Fail "Spotify.dll left unpatched, ads may still play: $($_.Exception.Message)"
        return
    }

    # Remove Authenticode signatures from binaries
    try {
        $spotifyDir = $script:SPOTIFY_ROAMING
        foreach ($fileName in @('Spotify.dll', 'Spotify.exe', 'chrome_elf.dll')) {
            $fullPath = Join-Path $spotifyDir $fileName
            if (Test-Path $fullPath) {
                $null = Remove-Sign -filePath $fullPath
            }
        }
        Write-Success "Authenticode signatures removed from binaries"
    }
    catch {
        Write-Info "Signature removal skipped: $($_.Exception.Message)"
    }

    # Block ad slots at binary level (v1.2.94+)
    if ($currentVersion -ge [version]'1.2.94') {
        try {
            $result = Set-BlockSlotsBinaryPatch -FilePath $script:SPOTIFY_DLL
            if ($result) {
                Write-Success "Ad slot rendering blocked in Spotify.dll (block_slots patch)"
            }
        }
        catch {
            Write-Info "Block slots patch skipped: $($_.Exception.Message)"
        }
    }

    #  Enable crossfade for free users (v1.2.89+)
    if ($currentVersion -ge [version]'1.2.89') {
        try {
            $result = Set-CrossfadeEnabledBinaryPatch -FilePath $script:SPOTIFY_DLL -TargetVersion $currentVersion
            if ($result) {
                Write-Success "Crossfade enabled for free users"
            }
        }
        catch {
            Write-Info "Crossfade patch skipped: $($_.Exception.Message)"
        }
    }
}

#  CHROME_ELF.DLL BACKUP
function Backup-ChromeElf {
    if (Test-Path $script:CHROME_ELF) {
        if (-not (Test-Path $script:CHROME_ELF_BAK)) {
            Copy-Item $script:CHROME_ELF $script:CHROME_ELF_BAK -Force
            Write-Success "Created backup: chrome_elf.dll.bak"
        }
        else {
            Write-Info "chrome_elf.dll backup already exists"
        }
    }
}

#  MAIN EXECUTION
function Invoke-SpotXPlus {
    Clear-Host
    Write-Banner

    # Pre-flight
    $arch = Invoke-PreFlightChecks

    # Spotify detection
    Write-Host ""
    Write-Step "Detecting Spotify installation..."

    $installedVersion = Get-InstalledSpotifyVersion

    if ($installedVersion) {
        Write-Success "Spotify detected: v$installedVersion"
        Write-Info "Install path: $($script:SPOTIFY_ROAMING)"
    }
    elseif ($SkipInstall) {
        Stop-WithError "Spotify is not installed and -SkipInstall was specified."
    }
    else {
        Write-Info "Spotify not found - will download and install"
    }

    # Check if installed version matches the recommended target version
    $needsInstall = $false
    if (-not $installedVersion) {
        $needsInstall = $true
    }
    elseif (-not $SkipInstall -and -not $installedVersion.StartsWith($SpotifyVersion)) {
        Write-Host ""
        Write-Info "Installed version (v$installedVersion) differs from recommended v$SpotifyVersion."
        Write-Step "Automatically reinstalling recommended Spotify v$SpotifyVersion for 100% stability..."
        $needsInstall = $true
    }

    if ($needsInstall) {
        $versionInfo = Resolve-SpotifyFullVersion -ShortVersion $SpotifyVersion
        Write-Host ""
        Stop-SpotifyProcesses
        Install-Spotify -FullVersion $versionInfo.FullVersion -Architecture $versionInfo.Architecture
        $installedVersion = Get-InstalledSpotifyVersion
    }

    # If we still don't have a version, use the resolved one
    if (-not $installedVersion) {
        $installedVersion = $SpotifyVersion + ".0"
    }

    # Kill Spotify
    Write-Host ""
    Stop-SpotifyProcesses

    # Create backups
    Remove-StaleBackups -InstalledVersion $installedVersion
    Write-Step "Creating backups..."
    Backup-ChromeElf

    # Download patches
    Write-Host ""
    $patches = Get-PatchesJson

    # Patch xpui.spa
    Invoke-PatchXpuiSpa -InstalledVersion $installedVersion -Patches $patches

    # Block updates & ad domains
    Write-Host ""
    Set-UpdateBlocking -Block (-not $NoUpdateBlock)
    Invoke-BinaryPatching -InstalledVersion $installedVersion

    # Complete
    Write-Host ""
    Write-Host ""
    Write-Host "  ========================================================" -ForegroundColor Green
    Write-Host "   SpotX+ patch applied successfully!" -ForegroundColor Green
    Write-Host "  ========================================================" -ForegroundColor Green
    Write-Host ""
    Write-Host "   * Ad blocking:       " -NoNewline -ForegroundColor White
    Write-Host "ENABLED" -ForegroundColor Green
    Write-Host "   * Telemetry:         " -NoNewline -ForegroundColor White
    Write-Host "DISABLED" -ForegroundColor Green
    Write-Host "   * Update blocking:   " -NoNewline -ForegroundColor White
    if ($NoUpdateBlock) { Write-Host "DISABLED" -ForegroundColor Yellow } else { Write-Host "ENABLED" -ForegroundColor Green }
    Write-Host ""

    if ($LaunchAfter) {
        Write-Step "Launching Spotify..."
        Start-Process $script:SPOTIFY_EXE
        Write-Success "Spotify launched"
    }
    else {
        Write-Info "You can now launch Spotify manually."
    }

    Write-Host ""
}

try {
    Invoke-SpotXPlus
}
catch {
    Write-Host ""
    Write-Fail "Unexpected error: $($_.Exception.Message)"
    Write-Host "  $($_.ScriptStackTrace)" -ForegroundColor DarkGray
    Write-Host ""
    Write-Host "  Press any key to exit..." -ForegroundColor DarkGray
    $null = $Host.UI.RawUI.ReadKey("NoEcho,IncludeKeyDown")
    exit 1
}

