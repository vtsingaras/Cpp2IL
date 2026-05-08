using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using Cpp2IL.Core.Api;
using Cpp2IL.Core.Graphs;
using Cpp2IL.Core.Il2CppApiFunctions;
using Cpp2IL.Core.ISIL;
using Cpp2IL.Core.Model.Contexts;
using Cpp2IL.Core.Utils;
using LibCpp2IL;

namespace Cpp2IL.Core.InstructionSets;

public class Arm64InstructionSet : Cpp2IlInstructionSet
{
    public override Memory<byte> GetRawBytesForMethod(MethodAnalysisContext context, bool isAttributeGenerator)
    {
        //Avoid use of capstone where possible
        if (true || context is not ConcreteGenericMethodAnalysisContext)
        {
            //Managed method or attr gen => grab raw byte range between method start and next method start.
            //Convert virtual addresses to file offsets first; on 64-bit binaries (Apple Silicon Mach-O at
            //0x100000000+, Linux/Windows arm64 PIE binaries) virtual addresses don't fit in `int`. Casting
            //a 64-bit virtual address to `int` truncates the high word and produces nonsense indices,
            //which on Apple Silicon caused practically every method to fall through to the unbounded
            //capstone fallback below.
            var startOfNextFunctionVa = MiscUtils.GetAddressOfNextFunctionStart(context.UnderlyingPointer);
            if (startOfNextFunctionVa > 0)
            {
                var rawStart = LibCpp2IlMain.Binary!.MapVirtualAddressToRaw(context.UnderlyingPointer);
                var rawEnd = LibCpp2IlMain.Binary.MapVirtualAddressToRaw(startOfNextFunctionVa);
                if (rawEnd > rawStart && rawStart >= 0 && rawEnd <= LibCpp2IlMain.Binary.RawLength)
                {
                    var count = checked((int)(rawEnd - rawStart));
                    return LibCpp2IlMain.Binary.GetRawBinaryContent().AsMemory(checked((int)rawStart), count);
                }
            }
        }

        var instructions = Arm64Utils.GetArm64MethodBodyAtVirtualAddress(context.UnderlyingPointer);

        return instructions.SelectMany(i => i.Bytes).ToArray();
    }

    public override List<InstructionSetIndependentInstruction> GetIsilFromMethod(MethodAnalysisContext context)
    {
        return [];
    }

    public override BaseKeyFunctionAddresses CreateKeyFunctionAddressesInstance() => new Arm64KeyFunctionAddresses();

    public override string PrintAssembly(MethodAnalysisContext context)
    {
        var sb = new StringBuilder();

        var instructions = Arm64Utils.GetArm64MethodBodyAtVirtualAddress(context.UnderlyingPointer);

        var first = true;
        foreach (var instruction in instructions)
        {
            if (!first)
                sb.AppendLine();

            first = false;
            sb.Append("0x").Append(instruction.Address.ToString("X")).Append(" ").Append(instruction.Mnemonic).Append(" ").Append(instruction.Operand);
        }

        return sb.ToString();
    }
}
