@echo off
fc /b C:\app\hello.txt C:\tests\expected.txt >nul && (echo 1> C:\logs\verifier\reward.txt) || (echo 0> C:\logs\verifier\reward.txt)
