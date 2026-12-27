using System.Xml.Linq;

namespace Bijecta.CliAuth.UnitTests;

public sealed class PackageBoundaryTests
{
    [Theory]
    [InlineData("Bijecta.CliAuth.Core")]
    [InlineData("Bijecta.CliAuth.Extensions")]
    [InlineData("Bijecta.CliAuth.Storage.File")]
    [InlineData("Bijecta.CliAuth.Storage.MacOS")]
    [InlineData("Bijecta.CliAuth.Storage.Linux")]
    [InlineData("Bijecta.CliAuth.Storage.Windows")]
    [InlineData("Bijecta.CliAuth.Storage.Protected")]
    public void PackageReferencesRespectCoreAndPlatformBoundaries(string package)
    {
        var project = XDocument.Load(Path.Combine(
            RepositoryRoot(), "src", package, $"{package}.csproj"));
        var references = project.Descendants("ProjectReference")
            .Select(reference => Path.GetFileNameWithoutExtension(
                reference.Attribute("Include")!.Value))
            .ToArray();

        if (package == "Bijecta.CliAuth.Core")
        {
            Assert.Empty(references);
        }
        else if (package == "Bijecta.CliAuth.Storage.Protected")
        {
            // The selection package joins the three platform packages, and adds nothing else.
            Assert.Equal(
                ["Bijecta.CliAuth.Core", "Bijecta.CliAuth.Storage.Linux", "Bijecta.CliAuth.Storage.MacOS",
                    "Bijecta.CliAuth.Storage.Windows"],
                references.Order(StringComparer.Ordinal));
            Assert.Empty(project.Descendants("PackageReference"));
            Assert.Empty(project.Descendants("Import"));
        }
        else
        {
            Assert.Equal(["Bijecta.CliAuth.Core"], references);
        }

        if (package == "Bijecta.CliAuth.Extensions")
        {
            // Extensions may add Microsoft.Extensions abstractions only, never another provider or backend package.
            Assert.All(project.Descendants("PackageReference"), reference =>
                Assert.StartsWith("Microsoft.Extensions.", reference.Attribute("Include")!.Value, StringComparison.Ordinal));
        }

        Assert.Empty(project.Descendants("FrameworkReference"));
        Assert.DoesNotContain(project.Descendants("PackageReference"), reference =>
            reference.Attribute("Include")!.Value == "System.CommandLine");
    }

    private static string RepositoryRoot()
    {
        for (var directory = new DirectoryInfo(AppContext.BaseDirectory);
             directory is not null;
             directory = directory.Parent)
        {
            if (File.Exists(Path.Combine(directory.FullName, "Bijecta.CliAuth.slnx")))
            {
                return directory.FullName;
            }
        }

        throw new DirectoryNotFoundException("Cannot locate the repository root.");
    }
}
