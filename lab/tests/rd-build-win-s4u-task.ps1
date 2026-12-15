whoami | Out-File C:\rdout\who.txt
& 'C:\Program Files\Rust stable MSVC 1.75\bin\cargo.exe' --version *> C:\rdout\cargo.txt
try { Set-Content C:\rdro\planted.txt x -ErrorAction Stop; 'ro write allowed' | Out-File C:\rdout\ro.txt } catch { 'ro write refused' | Out-File C:\rdout\ro.txt }
try { Set-Content C:\Windows\planted.txt x -ErrorAction Stop; 'windows write allowed' | Out-File C:\rdout\win.txt } catch { 'windows write refused' | Out-File C:\rdout\win.txt }
