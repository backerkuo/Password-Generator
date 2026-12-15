# 以 PowerShell 內建 HttpListener 提供本機靜態網站。
# 用途：讓瀏覽器以 http://localhost 開啟頁面，才能使用 Web Crypto 與剪貼簿 API。

param(
    [int]$Port = 8787
)

$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$rootFull = [System.IO.Path]::GetFullPath($root).TrimEnd('\') + '\'
$prefix = "http://localhost:$Port/"

$mime = @{
    '.html' = 'text/html; charset=utf-8'
    '.css'  = 'text/css; charset=utf-8'
    '.js'   = 'application/javascript; charset=utf-8'
    '.json' = 'application/json; charset=utf-8'
    '.svg'  = 'image/svg+xml'
    '.png'  = 'image/png'
    '.ico'  = 'image/x-icon'
    '.txt'  = 'text/plain; charset=utf-8'
}

$listener = New-Object System.Net.HttpListener
$listener.Prefixes.Add($prefix)

try {
    $listener.Start()
} catch {
    Write-Host "無法啟動 $prefix" -ForegroundColor Red
    Write-Host $_.Exception.Message -ForegroundColor Red
    Write-Host ""
    Write-Host "連接埠可能被占用，改用其他連接埠，例如：" -ForegroundColor Yellow
    Write-Host "    run.bat 8788"
    exit 1
}

Write-Host ""
Write-Host "  密碼產生器" -ForegroundColor Cyan
Write-Host "  $prefix" -ForegroundColor Green
Write-Host "  按 Ctrl+C 結束。"
Write-Host ""

try {
    Start-Process $prefix
} catch {
    cmd /c start "" $prefix | Out-Null
}

try {
    while ($listener.IsListening) {
        $context = $listener.GetContext()
        $request = $context.Request
        $response = $context.Response
        $status = 500

        try {
            $path = [System.Uri]::UnescapeDataString($request.Url.AbsolutePath)
            if ([string]::IsNullOrWhiteSpace($path) -or $path -eq '/') {
                $path = '/index.html'
            }

            $relative = $path.TrimStart('/').Replace('/', '\')
            $full = [System.IO.Path]::GetFullPath((Join-Path $rootFull $relative))

            if (-not $full.StartsWith($rootFull, [System.StringComparison]::OrdinalIgnoreCase)) {
                $status = 403
                $response.StatusCode = 403
                $response.ContentType = 'text/plain; charset=utf-8'
                $body = [System.Text.Encoding]::UTF8.GetBytes('403 Forbidden')
            } elseif (-not (Test-Path -LiteralPath $full -PathType Leaf)) {
                $status = 404
                $response.StatusCode = 404
                $response.ContentType = 'text/plain; charset=utf-8'
                $body = [System.Text.Encoding]::UTF8.GetBytes('404 Not Found')
            } else {
                $status = 200
                $response.StatusCode = 200
                $response.Headers['Cache-Control'] = 'no-store'
                $extension = [System.IO.Path]::GetExtension($full).ToLowerInvariant()
                if ($mime.ContainsKey($extension)) {
                    $response.ContentType = $mime[$extension]
                } else {
                    $response.ContentType = 'application/octet-stream'
                }
                $body = [System.IO.File]::ReadAllBytes($full)
            }

            $response.ContentLength64 = $body.Length
            $response.OutputStream.Write($body, 0, $body.Length)
        } catch {
            $status = 500
            try {
                $response.StatusCode = 500
                $body = [System.Text.Encoding]::UTF8.GetBytes('500 Internal Server Error')
                $response.ContentLength64 = $body.Length
                $response.OutputStream.Write($body, 0, $body.Length)
            } catch {
                # 連線可能已中斷，忽略。
            }
        } finally {
            try { $response.Close() } catch { }
            Write-Host ("{0}  {1}  {2}" -f (Get-Date).ToString('HH:mm:ss'), $status, $request.Url.PathAndQuery) -ForegroundColor DarkGray
        }
    }
} finally {
    try { $listener.Stop() } catch { }
    try { $listener.Close() } catch { }
}
