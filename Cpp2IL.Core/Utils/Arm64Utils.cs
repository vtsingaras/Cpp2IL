using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using Cpp2IL.Core.Extensions;
using Gee.External.Capstone;
using Gee.External.Capstone.Arm64;
using LibCpp2IL;

namespace Cpp2IL.Core.Utils;

public static class Arm64Utils
{
    private static readonly ConcurrentDictionary<Arm64RegisterId, string> CachedArm64RegNamesNew = new();
    private static CapstoneArm64Disassembler? _arm64Disassembler;

    public static string GetRegisterNameNew(Arm64RegisterId registerId)
    {
        var key = registerId;
        if (registerId == Arm64RegisterId.Invalid)
            return "";

        if (CachedArm64RegNamesNew.TryGetValue(key, out var ret))
            return ret;

        //General purpose registers: X0-X30 are 64-bit registers. Can be accessed via W0-W30 to only take lower 32-bits. These need upscaling.
        //Vector registers: V0-V31 are 128-bit vector registers. Aliased to Q0-Q31. D0-D31 are the lower half (64 bits), S0-S31 are the lower half of that (32 bits)
        //H0-H31 are the lower half of *that* (16 bits), and b0-b31 are the lowest 8 bits of the vector registers. All of these should be upscaled to V registers.

        //Upscale W registers to X.
        if (registerId is >= Arm64RegisterId.ARM64_REG_W0 and <= Arm64RegisterId.ARM64_REG_W30)
            registerId = (registerId - Arm64RegisterId.ARM64_REG_W0) + Arm64RegisterId.ARM64_REG_X0;

        if (registerId is >= Arm64RegisterId.ARM64_REG_X0 and <= Arm64RegisterId.ARM64_REG_X28)
        {
            ret = $"x{registerId - Arm64RegisterId.ARM64_REG_X0}";
            CachedArm64RegNamesNew[key] = ret;
            return ret;
        }

        if (registerId is Arm64RegisterId.ARM64_REG_SP)
        {
            CachedArm64RegNamesNew[key] = "sp";
            return "sp";
        }

        if (registerId is Arm64RegisterId.ARM64_REG_FP)
        {
            CachedArm64RegNamesNew[key] = "fp";
            return "fp";
        }

        if (registerId is Arm64RegisterId.ARM64_REG_LR)
        {
            CachedArm64RegNamesNew[key] = "lr";
            return "lr";
        }

        if (registerId is Arm64RegisterId.ARM64_REG_WZR or Arm64RegisterId.ARM64_REG_XZR)
        {
            //Zero register - upscale to x variant
            CachedArm64RegNamesNew[key] = "xzr";
            return "xzr";
        }

        //Upscale vector registers.
        //One by one.

        //B to V
        if (registerId is >= Arm64RegisterId.ARM64_REG_B0 and <= Arm64RegisterId.ARM64_REG_B31)
            registerId = (registerId - Arm64RegisterId.ARM64_REG_B0) + Arm64RegisterId.ARM64_REG_V0;

        //H to V
        if (registerId is >= Arm64RegisterId.ARM64_REG_H0 and <= Arm64RegisterId.ARM64_REG_H31)
            registerId = (registerId - Arm64RegisterId.ARM64_REG_H0) + Arm64RegisterId.ARM64_REG_V0;

        //S to V
        if (registerId is >= Arm64RegisterId.ARM64_REG_B0 and <= Arm64RegisterId.ARM64_REG_B31)
            registerId = (registerId - Arm64RegisterId.ARM64_REG_B0) + Arm64RegisterId.ARM64_REG_V0;

        //D to V
        if (registerId is >= Arm64RegisterId.ARM64_REG_D0 and <= Arm64RegisterId.ARM64_REG_D31)
            registerId = (registerId - Arm64RegisterId.ARM64_REG_D0) + Arm64RegisterId.ARM64_REG_V0;

        //Q to V
        if (registerId is >= Arm64RegisterId.ARM64_REG_Q0 and <= Arm64RegisterId.ARM64_REG_Q31)
            registerId = (registerId - Arm64RegisterId.ARM64_REG_Q0) + Arm64RegisterId.ARM64_REG_V0;

        ret = $"v{registerId - Arm64RegisterId.ARM64_REG_V0}";
        CachedArm64RegNamesNew[key] = ret;
        return ret;
    }

    private static void InitArm64Decompilation()
    {
        var disassembler = CapstoneDisassembler.CreateArm64Disassembler(LibCpp2IlMain.Binary!.IsBigEndian ? Arm64DisassembleMode.BigEndian : Arm64DisassembleMode.LittleEndian);
        disassembler.EnableInstructionDetails = true;
        disassembler.EnableSkipDataMode = true;
        disassembler.DisassembleSyntax = DisassembleSyntax.Intel;
        _arm64Disassembler = disassembler;
    }

    public static List<Arm64Instruction> GetArm64MethodBodyAtVirtualAddress(ulong virtAddress, bool managed = true, int count = -1)
    {
        if (_arm64Disassembler == null)
            InitArm64Decompilation();

        //We can't use CppMethodBodyBytes to get the byte array, because ARMv7 doesn't have filler bytes like x86 does.
        //So we can't work out the end of the method.
        //But we can find the start of the next one! (If managed)
        if (managed)
        {
            var startOfNext = MiscUtils.GetAddressOfNextFunctionStart(virtAddress);

            //We have to fall through to default behavior for the last method because we cannot accurately pinpoint its end
            if (startOfNext > 0)
            {
                var rawStartOfNextMethod = LibCpp2IlMain.Binary!.MapVirtualAddressToRaw(startOfNext);

                var rawStart = LibCpp2IlMain.Binary.MapVirtualAddressToRaw(virtAddress);
                if (rawStartOfNextMethod < rawStart)
                    rawStartOfNextMethod = LibCpp2IlMain.Binary.RawLength;

                byte[] bytes = LibCpp2IlMain.Binary.GetRawBinaryContent().SubArray((int)rawStart..(int)rawStartOfNextMethod);

                var iter = _arm64Disassembler!.Iterate(bytes, (long)virtAddress);
                if (count > 0)
                    iter = iter.Take(count);

                return iter.ToList();
            }
        }

        //Unmanaged function, walk forward 4 bytes at a time looking for an end-of-function instruction.
        //
        //Three things to know about the previous version of this loop, all of which combined to make
        //it the dominant cause of multi-hour Cpp2IL hangs on Apple Silicon Mach-O binaries:
        //
        //  1. The terminator predicate only matched the *exact* mnemonic `b` (unconditional branch /
        //     tail call) or `.byte` (skip-data sentinel). arm64 functions on Apple Clang almost always
        //     end with `ret`, never `b`. The comment said "look for first b or bl" but `bl`, `br`,
        //     `blr`, `ret`, `eret` were all absent from the predicate.
        //  2. With `EnableSkipDataMode = true` the disassembler decodes essentially any 4-byte sequence
        //     as some valid arm64 instruction (the ISA is dense; valid encodings cover a huge fraction
        //     of the 4-byte space), so `.byte` is rarely emitted either.
        //  3. `count == -1` is the documented default, disabling the secondary upper bound. The loop
        //     additionally re-evaluated `ret.Any(...)` every iteration — making the cost of each step
        //     O(n) over the growing list, the loop overall O(n²).
        //
        //In combination, on Mach-O the loop walked past the actual function end, into adjacent code
        //and rodata, never finding a terminator, and the player sat in capstone for hours.
        //
        //Fix: add `ret`, `eret`, `brk` to the terminator set; drop the LINQ Any() in favour of a bool
        //flag updated as we go; keep a hard upper bound (FALLBACK_MAX_INSTRUCTIONS = 1024) so we fail
        //fast in pathological cases instead of running forever.
        const int FALLBACK_MAX_INSTRUCTIONS = 1024;

        var pos = (int)LibCpp2IlMain.Binary!.MapVirtualAddressToRaw(virtAddress);
        var allBytes = LibCpp2IlMain.Binary.GetRawBinaryContent();
        List<Arm64Instruction> ret = [];
        var foundTerminator = false;

        while (!foundTerminator
               && (count == -1 || ret.Count < count)
               && ret.Count < FALLBACK_MAX_INSTRUCTIONS
               && pos + 4 <= allBytes.Length)
        {
            //All arm64 instructions are 4 bytes
            var added = _arm64Disassembler!.Iterate(allBytes.SubArray(pos..(pos + 4)), (long)virtAddress).ToList();
            ret.AddRange(added);
            foreach (var ins in added)
            {
                if (ins.Mnemonic is "b" or "ret" or "eret" or "brk" or ".byte")
                {
                    foundTerminator = true;
                    break;
                }
            }
            virtAddress += 4;
            pos += 4;
        }

        return ret;
    }
}
