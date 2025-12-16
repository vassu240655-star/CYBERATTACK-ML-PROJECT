# PowerShell script to run EDA analysis
Write-Host "========================================" -ForegroundColor Cyan
Write-Host "Running Comprehensive EDA Analysis" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""

# Change to scripts directory
Set-Location -Path "scripts"

# Run the Python script
python eda_comprehensive.py

Write-Host ""
Write-Host "========================================" -ForegroundColor Green
Write-Host "Analysis Complete!" -ForegroundColor Green
Write-Host "Check output/plots/ for visualization files" -ForegroundColor Green
Write-Host "========================================" -ForegroundColor Green

# Return to original directory
Set-Location -Path ".."

Read-Host "Press Enter to exit"


