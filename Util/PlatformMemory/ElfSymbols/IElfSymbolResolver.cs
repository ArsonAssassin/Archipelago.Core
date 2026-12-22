namespace Archipelago.Core.Util.PlatformMemory.ElfSymbols
{
    /// <summary>
    /// A strategy for finding a symbol in an ELF module that is loaded in another process.
    /// </summary>
    internal interface IElfSymbolResolver
    {
        /// <summary>Short name used in log messages.</summary>
        string Name { get; }

        /// <summary>
        /// Returns the address of <paramref name="symbolName"/> in process <paramref name="pid"/>,
        /// or <see cref="nint.Zero"/> if this strategy can't find it.
        /// </summary>
        nint Resolve(int pid, nint moduleBase, string symbolName);
    }
}
