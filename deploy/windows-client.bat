@echo off
chcp 65001 >nul
setlocal
rem natproxy Windows 客户端启动脚本（把这个文件和 natproxy.exe 放同一目录）
rem 用记事本打开，把下面 SERVER 和 KEY 改成你的服务端地址和管理页里「复制密钥」得到的 npk_...
set "SERVER=https://nat.example.com/tunnel"
set "KEY=npk_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"

if "%KEY%"=="npk_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx" (
  echo 请先用记事本编辑本文件，把 KEY 换成管理页里复制的密钥
  pause
  exit /b 1
)

"%~dp0natproxy.exe" client --server "%SERVER%" --key "%KEY%"
pause
