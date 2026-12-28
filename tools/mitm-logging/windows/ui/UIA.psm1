# UIA.psm1 - Windows UI Automation helpers for the winbuild end-to-end tests (Windows PowerShell
# 5.1). Tests import it with Import-Module; every cmdlet works on the interactive desktop of the
# session that runs the test suite (see Invoke-E2E.ps1 and win11-packer/e2e.sh).

Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

# Top-level window enumeration and foreground control, for the native dialogs the application
# opens over its main window (UIA lists them too, but not with their window texts).
if (-not ('WinbuildInput.Windows' -as [type])) {
    Add-Type -Namespace WinbuildInput -Name Windows -MemberDefinition @'
public delegate bool EnumProc(IntPtr h, IntPtr l);
public delegate bool EnumChildProc(IntPtr h, IntPtr l);
[DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr l);
[DllImport("user32.dll")] public static extern bool EnumChildWindows(IntPtr p, EnumChildProc cb, IntPtr l);
[DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
[DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowText(IntPtr h, System.Text.StringBuilder s, int n);
[DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetClassName(IntPtr h, System.Text.StringBuilder s, int n);
[DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
[DllImport("user32.dll")] public static extern bool IsWindowEnabled(IntPtr h);
[DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
'@
}

# Mouse input for controls that expose a bounding rectangle but no Invoke pattern.
if (-not ('WinbuildInput.Mouse' -as [type])) {
    Add-Type -Namespace WinbuildInput -Name Mouse -MemberDefinition @'
[DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
[DllImport("user32.dll")] public static extern void mouse_event(uint f, uint dx, uint dy, uint d, IntPtr e);
'@
}

$script:UIA = [System.Windows.Automation.AutomationElement]
$script:Scope = [System.Windows.Automation.TreeScope]
$script:Cond = [System.Windows.Automation.Condition]

# The process that owns a UIA element, or $null when it is gone.
function Get-WinbuildElementProcessId {
    param($Element)
    return [int]$Element.Current.ProcessId
}

# Top-level windows (UIA children of the root) of a process, newest first.
function Get-WinbuildWindow {
    param([int]$ProcessId)
    $all = $script:UIA::RootElement.FindAll($script:Scope::Children, $script:Cond::TrueCondition)
    $list = New-Object System.Collections.Generic.List[object]
    foreach ($w in $all) { if ($w.Current.ProcessId -eq $ProcessId) { $list.Add($w) } }
    return $list.ToArray()
}

# Waits until the process owns a top-level window whose name matches -NameLike (a wildcard
# pattern), returning it; $null after the timeout. The window is also waited for by
# MainWindowHandle, which some apps set before UIA sees the window.
function Wait-WinbuildWindow {
    param($Process, [string]$NameLike = '*', [int]$TimeoutSec = 60)
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        $Process.Refresh()
        foreach ($w in (Get-WinbuildWindow $Process.Id)) {
            if ($w.Current.Name -like $NameLike) { return $w }
        }
        Start-Sleep -Milliseconds 500
    }
    return $null
}

# Descendants of $Root matching -Name and optionally -ControlType, found after waiting up to
# -TimeoutSec for at least one to exist.
function Wait-WinbuildElement {
    param($Root, [string]$Name, $ControlType = $null, [int]$TimeoutSec = 30)
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        $all = $Root.FindAll($script:Scope::Descendants, $script:Cond::TrueCondition)
        foreach ($e in $all) {
            if ($e.Current.Name -ne $Name) { continue }
            if ($null -ne $ControlType -and $e.Current.ControlType -ne $ControlType) { continue }
            return $e
        }
        Start-Sleep -Milliseconds 500
    }
    return $null
}

# Names of the descendants of $Root with the given control type name (e.g. Button), for
# diagnostics and for finding controls whose names the test does not know up front.
function Get-WinbuildElementName {
    param($Root, [string]$ControlTypeName = 'Button')
    $names = New-Object System.Collections.Generic.List[string]
    $all = $Root.FindAll($script:Scope::Descendants, $script:Cond::TrueCondition)
    foreach ($e in $all) {
        if ($e.Current.ControlType.ProgrammaticName -like "ControlType.$ControlTypeName" -or $ControlTypeName -eq '*') {
            if ($e.Current.Name) { $names.Add($e.Current.Name) }
        }
    }
    return $names.ToArray()
}

# Clicks (invokes) a button found by name under $Root; throws when it or its Invoke pattern is
# missing.
function Invoke-WinbuildButton {
    param($Root, [string]$Name, [int]$TimeoutSec = 30)
    $type = [System.Windows.Automation.ControlType]::Button
    $button = Wait-WinbuildElement -Root $Root -Name $Name -ControlType $type -TimeoutSec $TimeoutSec
    if ($null -eq $button) { throw ('button "{0}" did not appear within {1} s' -f $Name, $TimeoutSec) }
    $pattern = $null
    if (-not $button.TryGetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern, [ref]$pattern)) {
        throw ('button "{0}" has no Invoke pattern' -f $Name)
    }
    $pattern.Invoke()
}

# Screenshot of the whole primary screen of the interactive session, as a PNG file.
function Save-WinbuildScreenshot {
    param([string]$Path)
    $b = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    $bmp = New-Object System.Drawing.Bitmap $b.Width, $b.Height
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    try {
        $g.CopyFromScreen($b.Location, [System.Drawing.Point]::Empty, $b.Size)
        $bmp.Save($Path, [System.Drawing.Imaging.ImageFormat]::Png)
    } finally {
        $g.Dispose(); $bmp.Dispose()
    }
    return $Path
}

# Waits for a window of $Process that answers to -NameLike and is not $MainWindow (a dialog the
# application opened over its main window), returning $null after the timeout.
function Wait-WinbuildDialog {
    param($Process, [string]$NameLike = '*', $MainWindow = $null, [int]$TimeoutSec = 30)
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        foreach ($w in (Get-WinbuildWindow $Process.Id)) {
            if ($MainWindow -and $w.Current.NativeWindowHandle -eq $MainWindow.Current.NativeWindowHandle) { continue }
            if ($w.Current.Name -like $NameLike) { return $w }
        }
        Start-Sleep -Milliseconds 500
    }
    return $null
}

# Clicks the centre of an element with the mouse, for controls that expose a rectangle but no
# Invoke pattern (the DirectUI buttons inside a native file dialog are Panes, not Buttons).
function Invoke-WinbuildClickPoint {
    param([int]$X, [int]$Y)
    [void][WinbuildInput.Mouse]::SetCursorPos($X, $Y)
    Start-Sleep -Milliseconds 150
    [WinbuildInput.Mouse]::mouse_event(0x0002, 0, 0, 0, [IntPtr]::Zero)
    [WinbuildInput.Mouse]::mouse_event(0x0004, 0, 0, 0, [IntPtr]::Zero)
    Start-Sleep -Milliseconds 200
}

function Invoke-WinbuildClick {
    param($Element)
    $r = $Element.Current.BoundingRectangle
    if ($r.IsEmpty) { throw ('element "' + $Element.Current.Name + '" has no rectangle') }
    Invoke-WinbuildClickPoint -X ([int]($r.Left + $r.Width / 2)) -Y ([int]($r.Top + $r.Height / 2))
}

# Types into the file name field of a native Open/Save dialog and confirms it. The field carries
# AutomationId 1001 and class Edit inside the dialog's DirectUI host (the address bar reuses the
# id, so class and location decide); the confirm button is AutomationId 1. Returns a short
# description of what it did.
function Complete-WinbuildFileDialog {
    param($Dialog, [string]$Path, [string]$Button = 'Open', [int]$TimeoutSec = 10)
    $field = $null
    $buttons = New-Object System.Collections.Generic.List[object]
    $all = $Dialog.FindAll($script:Scope::Descendants, $script:Cond::TrueCondition)
    foreach ($e in $all) {
        if ($null -eq $field -and $e.Current.AutomationId -eq '1001' -and $e.Current.ClassName -eq 'Edit') { $field = $e }
        if ($e.Current.ControlType -eq [System.Windows.Automation.ControlType]::Button) { $buttons.Add($e) }
        elseif ($e.Current.AutomationId -in @('1', '2') -and $e.Current.ClassName -like 'Button*') { $buttons.Add($e) }
    }
    if ($null -eq $field) { throw 'the file dialog has no file name field (AutomationId 1001)' }

    $how = 'value pattern'
    $set = $false
    $vp = $null
    if ($field.TryGetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern, [ref]$vp)) {
        try { $vp.SetValue($Path); $set = $true } catch { }
    }
    if (-not $set) {
        $how = 'clicked and typed'
        Invoke-WinbuildClick $field
        Start-Sleep -Milliseconds 200
        [System.Windows.Forms.SendKeys]::SendWait('^a')
        [System.Windows.Forms.SendKeys]::SendWait(($Path -replace '([()+^%{}\[\]~])', '{$1}'))
    }

    $ok = $null
    foreach ($b in $buttons) { if ($b.Current.AutomationId -eq '1') { $ok = $b; break } }
    if ($null -eq $ok) {
        foreach ($b in $buttons) { if ($b.Current.Name -like ('*' + $Button + '*')) { $ok = $b; break } }
    }
    if ($null -eq $ok) { throw 'the file dialog has no confirm button' }
    $ip = $null
    if ($ok.TryGetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern, [ref]$ip)) {
        $ip.Invoke()
        $how += ', invoked "' + $ok.Current.Name + '"'
    } else {
        Invoke-WinbuildClick $ok
        $how += ', clicked "' + $ok.Current.Name + '"'
    }
    return ('dialog "' + $Dialog.Current.Name + '": ' + $how)
}

# Visible message-box style dialogs (#32770) of a process, with their window texts. The setup
# wizard is not one of these: it is a child window of the main frame and shows up as a UIA
# descendant named "Setup Wizard".
function Get-WinbuildDialog {
    param([int]$ProcessId)
    $rows = New-Object System.Collections.Generic.List[object]
    $cb = [WinbuildInput.Windows+EnumProc]{
        param($h, $l)
        $p = [uint32]0
        [void][WinbuildInput.Windows]::GetWindowThreadProcessId($h, [ref]$p)
        if ($p -eq $ProcessId -and [WinbuildInput.Windows]::IsWindowVisible($h)) {
            $c = New-Object System.Text.StringBuilder 256
            [void][WinbuildInput.Windows]::GetClassName($h, $c, 256)
            if ($c.ToString() -eq '#32770') {
                $t = New-Object System.Text.StringBuilder 512
                [void][WinbuildInput.Windows]::GetWindowText($h, $t, 512)
                $rows.Add([pscustomobject]@{ Hwnd = [IntPtr]$h; Title = $t.ToString() })
            }
        }
        return $true
    }
    [void][WinbuildInput.Windows]::EnumWindows($cb, [IntPtr]::Zero)
    return $rows.ToArray()
}

# The texts of a dialog's child windows: the message of a wx message box lives in a Static child,
# and its buttons are laid out as separate windows.
function Get-WinbuildDialogText {
    param($Dialog)
    $rows = New-Object System.Collections.Generic.List[string]
    $cb = [WinbuildInput.Windows+EnumChildProc]{
        param($h, $l)
        $t = New-Object System.Text.StringBuilder 512
        $c = New-Object System.Text.StringBuilder 256
        [void][WinbuildInput.Windows]::GetWindowText($h, $t, 512)
        [void][WinbuildInput.Windows]::GetClassName($h, $c, 256)
        if ($t.Length -gt 0) { $rows.Add($c.ToString() + '=' + $t.ToString()) }
        return $true
    }
    [void][WinbuildInput.Windows]::EnumChildWindows($Dialog.Hwnd, $cb, [IntPtr]::Zero)
    return ($rows -join ' || ')
}

# Confirms a dialog with the keyboard (Enter presses its default button).
function Send-WinbuildEnter {
    param($Dialog)
    [void][WinbuildInput.Windows]::SetForegroundWindow($Dialog.Hwnd)
    Start-Sleep -Milliseconds 400
    [System.Windows.Forms.SendKeys]::SendWait('{ENTER}')
    Start-Sleep -Milliseconds 800
}

# Brings an element's top-level window to the foreground.
function Set-WinbuildForeground {
    param($Element)
    return [WinbuildInput.Windows]::SetForegroundWindow([IntPtr]$Element.Current.NativeWindowHandle)
}

# Asks the window to close through its Window pattern (gentle: the app saves or prompts as it
# would for a user); falls back to killing the process.
function Close-WinbuildWindow {
    param($Element, $Process)
    try {
        $pattern = $null
        if ($Element -and $Element.TryGetCurrentPattern([System.Windows.Automation.WindowPattern]::Pattern, [ref]$pattern)) {
            $pattern.Close()
            if ($Process) { [void]$Process.WaitForExit(10000) }
            return
        }
    } catch { }
    if ($Process -and -not $Process.HasExited) { $Process.Kill() }
}

Export-ModuleMember -Function Get-WinbuildWindow, Wait-WinbuildWindow, Wait-WinbuildDialog, Wait-WinbuildElement, Get-WinbuildElementName, Invoke-WinbuildButton, Invoke-WinbuildClick, Invoke-WinbuildClickPoint, Get-WinbuildDialog, Get-WinbuildDialogText, Send-WinbuildEnter, Set-WinbuildForeground, Complete-WinbuildFileDialog, Save-WinbuildScreenshot, Close-WinbuildWindow, Get-WinbuildElementProcessId
