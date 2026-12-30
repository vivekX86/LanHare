param(
    [Parameter(Mandatory = $true)][string]$ExePath,
    [string]$ManifestPath = ''
)
$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrEmpty($ManifestPath)) {
    $ManifestPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'native\app.manifest'
}
if (-not (Test-Path -LiteralPath $ExePath)) { throw "Exe not found: $ExePath" }
if (-not (Test-Path -LiteralPath $ManifestPath)) { throw "Manifest not found: $ManifestPath" }

$xml = [IO.File]::ReadAllBytes($ManifestPath)
$cs = @"
using System;
using System.Runtime.InteropServices;
public static class PeManifest {
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern IntPtr BeginUpdateResourceW(string pFileName, bool bDeleteExistingResources);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool UpdateResourceW(IntPtr hUpdate, IntPtr lpType, IntPtr lpName, ushort wLanguage, byte[] lpData, uint cbData);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool EndUpdateResourceW(IntPtr hUpdate, bool fDiscard);

    public static void Embed(string exe, byte[] data) {
        IntPtr h = BeginUpdateResourceW(exe, false);
        if (h == IntPtr.Zero) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "BeginUpdateResourceW failed");
        // RT_MANIFEST = 24, CREATEPROCESS_MANIFEST_RESOURCE_ID = 1, neutral/en-US lang 1033
        if (!UpdateResourceW(h, (IntPtr)24, (IntPtr)1, 1033, data, (uint)data.Length)) {
            int err = Marshal.GetLastWin32Error();
            EndUpdateResourceW(h, true);
            throw new System.ComponentModel.Win32Exception(err, "UpdateResourceW failed");
        }
        if (!EndUpdateResourceW(h, false)) {
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "EndUpdateResourceW failed");
        }
    }
}
"@
Add-Type -TypeDefinition $cs
[PeManifest]::Embed((Resolve-Path -LiteralPath $ExePath).Path, $xml)
Write-Host "Embedded requireAdministrator manifest into $ExePath ($($xml.Length) bytes)"
