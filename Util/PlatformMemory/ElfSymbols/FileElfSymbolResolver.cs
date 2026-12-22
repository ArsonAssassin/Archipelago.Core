using Serilog;

namespace Archipelago.Core.Util.PlatformMemory.ElfSymbols
{
    /// <summary>
    /// Finds symbols by parsing the module's ELF file on disk, searching .dynsym and then .symtab.
    /// Works when the section headers aren't loaded into memory (true for most binaries) and when the symbol is
    /// global but not exported, e.g. EEmem in Linux builds of PCSX2.
    /// </summary>
    internal class FileElfSymbolResolver : IElfSymbolResolver
    {
        public string Name => "ELF file symbol lookup";

        public nint Resolve(int pid, nint moduleBase, string exportName)
        {
            try
            {
                string? modulePath = GetModulePathAtAddress(pid, moduleBase);
                if (modulePath == null)
                {
                    Log.Logger.Warning($"Could not find a mapped module at 0x{moduleBase:X} in process {pid}");
                    return nint.Zero;
                }

                byte[]? elf = ReadModuleFile(pid, modulePath);
                if (elf == null)
                {
                    Log.Logger.Warning($"Could not read module file '{modulePath}' for process {pid}");
                    return nint.Zero;
                }

                return FindELFSymbol(elf, moduleBase, exportName, modulePath);
            }
            catch (Exception ex)
            {
                Log.Logger.Error($"Error finding export '{exportName}': {ex.Message}");
                return nint.Zero;
            }
        }

        /// <summary>
        /// Returns the backing file path of the mapping that starts at <paramref name="address"/>.
        /// </summary>
        private static string? GetModulePathAtAddress(int pid, nint address)
        {
            foreach (var line in File.ReadLines($"/proc/{pid}/maps"))
            {
                // Format: start-end perms offset dev inode [path]
                var parts = line.Split(' ', 6, StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length < 6) continue;

                var range = parts[0].Split('-');
                if (range.Length != 2) continue;
                if (Convert.ToUInt64(range[0], 16) != (ulong)address) continue;

                string path = parts[5].Trim();
                if (path.EndsWith(" (deleted)")) path = path[..^" (deleted)".Length];
                return path.StartsWith('/') ? path : null;
            }
            return null;
        }

        /// <summary>
        /// Reads a module's file from disk. Falls back to the target's root (/proc/pid/root) so modules inside
        /// another mount namespace (e.g. Flatpak) can still be read.
        /// </summary>
        private static byte[]? ReadModuleFile(int pid, string path)
        {
            foreach (var candidate in new[] { path, $"/proc/{pid}/root{path}" })
            {
                try
                {
                    if (File.Exists(candidate))
                        return File.ReadAllBytes(candidate);
                }
                catch (Exception ex)
                {
                    Log.Logger.Debug($"Could not read '{candidate}': {ex.Message}");
                }
            }
            return null;
        }

        /// <summary>
        /// Finds a symbol in an ELF64 file image and returns its address in the target process.
        /// Searches the dynamic symbol table (exports) first, then the full symbol table if the binary is not stripped.
        /// Section headers are not guaranteed to be mapped into memory, which is why the file on disk is parsed.
        /// </summary>
        private static nint FindELFSymbol(byte[] elf, nint moduleBase, string symbolName, string modulePath)
        {
            const uint SHT_SYMTAB = 2;
            const uint SHT_DYNSYM = 11;
            const uint PT_LOAD = 1;
            const int SYM_ENTRY_SIZE = 24; // sizeof(Elf64_Sym)

            if (elf.Length < 64 || elf[0] != 0x7F || elf[1] != 'E' || elf[2] != 'L' || elf[3] != 'F')
            {
                Log.Logger.Warning($"'{modulePath}' is not an ELF file");
                return nint.Zero;
            }
            if (elf[4] != 2)
            {
                Log.Logger.Warning("32-bit ELF not supported");
                return nint.Zero;
            }

            ulong phoff = BitConverter.ToUInt64(elf, 32);
            ulong shoff = BitConverter.ToUInt64(elf, 40);
            ushort phentsize = BitConverter.ToUInt16(elf, 54);
            ushort phnum = BitConverter.ToUInt16(elf, 56);
            ushort shentsize = BitConverter.ToUInt16(elf, 58);
            ushort shnum = BitConverter.ToUInt16(elf, 60);

            // Load bias: difference between where the first PT_LOAD segment was mapped and its link-time address.
            // For PIE binaries the link-time address is usually 0; for non-PIE it equals the mapped address.
            ulong minVaddr = ulong.MaxValue;
            for (int i = 0; i < phnum; i++)
            {
                int ph = (int)phoff + i * phentsize;
                if (ph + 56 > elf.Length) break;
                if (BitConverter.ToUInt32(elf, ph) != PT_LOAD) continue;
                ulong vaddr = BitConverter.ToUInt64(elf, ph + 16);
                minVaddr = Math.Min(minVaddr, vaddr & ~0xFFFUL);
            }
            if (minVaddr == ulong.MaxValue) minVaddr = 0;
            ulong loadBias = (ulong)moduleBase - minVaddr;

            if (shoff == 0 || shnum == 0 || (long)shoff + (long)shnum * shentsize > elf.Length)
            {
                Log.Logger.Warning($"'{modulePath}' has no section headers");
                return nint.Zero;
            }

            bool foundAnyTable = false;
            foreach (uint wantedType in new[] { SHT_DYNSYM, SHT_SYMTAB })
            {
                for (int i = 0; i < shnum; i++)
                {
                    int sh = (int)shoff + i * shentsize;
                    if (BitConverter.ToUInt32(elf, sh + 4) != wantedType) continue;
                    foundAnyTable = true;

                    ulong symOffset = BitConverter.ToUInt64(elf, sh + 24);
                    ulong symSize = BitConverter.ToUInt64(elf, sh + 32);
                    uint strIndex = BitConverter.ToUInt32(elf, sh + 40); // sh_link -> associated string table
                    if (strIndex >= shnum) continue;

                    int strSh = (int)shoff + (int)strIndex * shentsize;
                    ulong strOffset = BitConverter.ToUInt64(elf, strSh + 24);
                    ulong strSize = BitConverter.ToUInt64(elf, strSh + 32);
                    if (strOffset + strSize > (ulong)elf.Length || symOffset + symSize > (ulong)elf.Length) continue;

                    for (ulong s = symOffset; s + SYM_ENTRY_SIZE <= symOffset + symSize; s += SYM_ENTRY_SIZE)
                    {
                        uint stName = BitConverter.ToUInt32(elf, (int)s);
                        ulong stValue = BitConverter.ToUInt64(elf, (int)s + 8);
                        if (stName == 0 || stValue == 0 || stName >= strSize) continue;

                        if (NameEquals(elf, (int)(strOffset + stName), symbolName))
                        {
                            string table = wantedType == SHT_DYNSYM ? ".dynsym" : ".symtab";
                            Log.Logger.Debug($"Found symbol '{symbolName}' in {table} of '{modulePath}' at offset 0x{stValue:X}");
                            return (nint)(loadBias + stValue);
                        }
                    }
                }
            }

            Log.Logger.Warning(foundAnyTable
                ? $"Symbol '{symbolName}' not found in '{modulePath}'"
                : $"'{modulePath}' has no symbol tables (.dynsym/.symtab)");
            return nint.Zero;
        }

        private static bool NameEquals(byte[] buffer, int offset, string name)
        {
            if (offset + name.Length >= buffer.Length) return false;
            for (int i = 0; i < name.Length; i++)
            {
                if (buffer[offset + i] != name[i]) return false;
            }
            return buffer[offset + name.Length] == 0;
        }
    }
}
