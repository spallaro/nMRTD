using System.Runtime.CompilerServices;
using System.Text.RegularExpressions;

namespace nMRTD.Tests.Verification;

/// <summary>
/// <c>nMRTD.Verification</c> is not part of JMRTD: the ported code must not depend on it, so that it stays comparable
/// with the original.
/// </summary>
public class SeparationTests
{
    [Fact]
    public void ThePortedCodeDoesNotUseVerification()
    {
        string library = Path.GetFullPath(Path.Combine(Path.GetDirectoryName(ThisFile())!, "..", "..", "nMRTD"));
        if (!Directory.Exists(library))
        {
            return; // The tests run without the sources (or were built with normalized paths).
        }

        string separator = Path.DirectorySeparatorChar.ToString();
        string[] files = Directory.GetFiles(library, "*.cs", SearchOption.AllDirectories)
            .Where(file => !new[] { "obj", "bin", "Verification" }.Any(folder => file.Contains(separator + folder + separator)))
            .ToArray();
        Assert.True(files.Length > 100);

        // "Verification" followed by a type, or a using of the namespace; not the word in a comment or an enum member.
        var reference = new Regex(@"nMRTD\.Verification\b|\bVerification\.(Passive|Active|Chip|Csca|Pace)|\bCscaTrustStore\b|\bPaceChipAuthentication(Result)?\b|\bPassiveAuthentication(Result)?\b\s*[.(]");
        Assert.DoesNotContain(files, file => reference.IsMatch(File.ReadAllText(file)));
    }

    private static string ThisFile([CallerFilePath] string path = "") => path;
}
