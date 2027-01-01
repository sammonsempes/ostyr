Add-Type -AssemblyName System.Windows.Forms
$text = $args[0]
$seconds = [int]$args[1]
if (-not $seconds) { $seconds = 20 }
$script:code = 13
if ($args[2] -eq 'tray') {
    Add-Type -AssemblyName System.Drawing
    $icon = New-Object System.Windows.Forms.NotifyIcon
    $icon.Icon = [System.Drawing.SystemIcons]::Shield
    $icon.Text = 'Ostyr remote desktop active'
    $icon.Visible = $true
    $icon.ShowBalloonTip(5000, 'Ostyr remote desktop', 'A technician is connected', 'Warning')
    foreach ($tick in 1..($seconds * 10)) { [System.Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 100 }
    $icon.Visible = $false
    exit 0
}
if ($args[2] -eq 'box') {
    $answer = [System.Windows.Forms.MessageBox]::Show($text, 'Ostyr consent helper', 'YesNo', 'Warning', 'Button2')
    if ($answer -eq 'Yes') { exit 10 } else { exit 11 }
}
$form = New-Object System.Windows.Forms.Form
$form.Text = 'Ostyr consent helper'
$form.TopMost = $true
$form.StartPosition = 'CenterScreen'
$form.Width = 420
$form.Height = 160
$form.FormBorderStyle = 'FixedDialog'
$label = New-Object System.Windows.Forms.Label
$label.Text = $text
$label.Left = 10; $label.Top = 10; $label.Width = 380; $label.Height = 50
$yes = New-Object System.Windows.Forms.Button
$yes.Text = 'Yes'; $yes.Left = 100; $yes.Top = 80; $yes.Add_Click({ $script:code = 10; $form.Close() })
$no = New-Object System.Windows.Forms.Button
$no.Text = 'No'; $no.Left = 220; $no.Top = 80; $no.Add_Click({ $script:code = 11; $form.Close() })
$timer = New-Object System.Windows.Forms.Timer
$timer.Interval = $seconds * 1000
$timer.Add_Tick({ $script:code = 12; $form.Close() })
$timer.Start()
$form.Controls.AddRange(@($label, $yes, $no))
[void]$form.ShowDialog()
exit $script:code
