using System.Text;
using Serilog;

namespace Archipelago.Core.Util.PlatformMemory.ElfSymbols
{
    /// <summary>
    /// Finds exported symbols by reading the section headers and .dynsym/.dynstr from the module's image in the
    /// target process's memory. This is the original LinuxMemory.GetExportAddress implementation.
    /// </summary>
    internal class MemoryElfExportResolver : IElfSymbolResolver
    {
        private readonly IInvocableMemory _memory;

        public MemoryElfExportResolver(IInvocableMemory memory)
        {
            _memory = memory;
        }

        public string Name => "In-memory export lookup";

        public nint Resolve(int pid, nint moduleBase, string exportName)
        {
            nint processHandle = _memory.OpenProcess(0x0010 | 0x0008, false, pid);
            if (processHandle == nint.Zero)
            {
                Log.Logger.Error($"Failed to open process {pid}");
                return nint.Zero;
            }

            try
            {
                return FindELFExport(processHandle, moduleBase, exportName);
            }
            finally
            {
                _memory.CloseHandle(processHandle);
            }
        }

        private nint FindELFExport(nint processHandle, nint moduleBase, string exportName)
        {
            try
            {
                // Read ELF64 header (64 bytes)
                byte[] elfHeader = new byte[64];
                if (!_memory.ReadProcessMemory(processHandle, (ulong)moduleBase, elfHeader, elfHeader.Length, out _))
                {
                    Log.Logger.Warning("Failed to read ELF header");
                    return nint.Zero;
                }

                if (elfHeader[0] != 0x7F || elfHeader[1] != 'E' || elfHeader[2] != 'L' || elfHeader[3] != 'F')
                {
                    Log.Logger.Warning("Invalid ELF magic number");
                    return nint.Zero;
                }

                bool is64Bit = elfHeader[4] == 2;
                if (!is64Bit)
                {
                    Log.Logger.Warning("32-bit ELF not supported");
                    return nint.Zero;
                }

                ulong shoff = BitConverter.ToUInt64(elfHeader, 40);
                ushort shentsize = BitConverter.ToUInt16(elfHeader, 58);
                ushort shnum = BitConverter.ToUInt16(elfHeader, 60);
                ushort shstrndx = BitConverter.ToUInt16(elfHeader, 62);

                byte[] sectionHeaders = new byte[shentsize * shnum];
                if (!_memory.ReadProcessMemory(processHandle, (ulong)moduleBase + shoff, sectionHeaders, sectionHeaders.Length, out _))
                {
                    Log.Logger.Warning("Failed to read section headers");
                    return nint.Zero;
                }

                ulong dynsymOffset = 0, dynsymSize = 0;
                ulong dynstrOffset = 0, dynstrSize = 0;

                for (int i = 0; i < shnum; i++)
                {
                    int offset = i * shentsize;
                    uint sh_type = BitConverter.ToUInt32(sectionHeaders, offset + 4);
                    ulong sh_offset = BitConverter.ToUInt64(sectionHeaders, offset + 24);
                    ulong sh_size = BitConverter.ToUInt64(sectionHeaders, offset + 32);

                    if (sh_type == 11) // SHT_DYNSYM
                    {
                        dynsymOffset = sh_offset;
                        dynsymSize = sh_size;
                    }
                    else if (sh_type == 3 && i != shstrndx && dynstrOffset == 0) // SHT_STRTAB (first non-shstrtab)
                    {
                        dynstrOffset = sh_offset;
                        dynstrSize = sh_size;
                    }
                }

                if (dynsymOffset == 0 || dynstrOffset == 0)
                {
                    Log.Logger.Warning("Could not find .dynsym or .dynstr sections");
                    return nint.Zero;
                }

                byte[] dynstr = new byte[dynstrSize];
                if (!_memory.ReadProcessMemory(processHandle, (ulong)moduleBase + dynstrOffset, dynstr, (int)dynstrSize, out _))
                {
                    Log.Logger.Warning("Failed to read .dynstr");
                    return nint.Zero;
                }

                const int SYM_ENTRY_SIZE = 24; // sizeof(Elf64_Sym)
                int numSymbols = (int)(dynsymSize / SYM_ENTRY_SIZE);

                for (int i = 0; i < numSymbols; i++)
                {
                    byte[] symEntry = new byte[SYM_ENTRY_SIZE];
                    if (!_memory.ReadProcessMemory(processHandle,
                            (ulong)moduleBase + dynsymOffset + (ulong)(i * SYM_ENTRY_SIZE),
                            symEntry, SYM_ENTRY_SIZE, out _))
                        continue;

                    uint st_name = BitConverter.ToUInt32(symEntry, 0);
                    ulong st_value = BitConverter.ToUInt64(symEntry, 8);

                    if (st_name >= dynstrSize) continue;

                    string symbolName = GetNullTerminatedString(dynstr, (int)st_name);
                    if (symbolName == exportName)
                        return (nint)((ulong)moduleBase + st_value);
                }

                Log.Logger.Warning($"Export '{exportName}' not found in ELF symbol table");
                return nint.Zero;
            }
            catch (Exception ex)
            {
                Log.Logger.Error($"Error parsing ELF: {ex.Message}");
                return nint.Zero;
            }
        }

        private string GetNullTerminatedString(byte[] buffer, int offset)
        {
            int length = 0;
            while (offset + length < buffer.Length && buffer[offset + length] != 0)
                length++;
            return Encoding.UTF8.GetString(buffer, offset, length);
        }
    }
}
