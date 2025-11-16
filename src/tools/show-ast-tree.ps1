using module ..\core\ast-model.psm1

function Show-AstTree {
    param([string]$Path)

    $colorMode = 0

    $astModel = [AstModel]::new($Path)
    $ast = $astModel.ast
    $hierarchy = $astModel.astMap

    $colors = @("Gray", "Cyan", "Green", "Yellow", "Magenta", "DarkCyan", "DarkGreen", "DarkYellow")
    $colorsMap = @{}
    $colorOffset = 0

    $offset = 70
    function Visualize($Id, $Prefix = @(), $Level = 0) {
        $children = $hierarchy[$Id]
        $count = $children.Count

        for ($i = 0; $i -lt $count; $i++) {
            $child = $children[$i]
            $isLast = ($i -eq $count - 1)

            $linePrefix = ($Prefix -join "")
            $branch = if ($isLast) { "└─" } else { "├─" }

            $text = TextPrepare($child)
            $nodeName = $child.GetType().Name

            if ($colorMode -eq 0) {
                $color = $colors[$Level % $colors.Count]
            }
            else {
                if ($colorsMap.ContainsKey($nodeName)) {
                    $color = $colorsMap[$nodeName]
                }
                else {
                    $color = $colors[$colorOffset]
                    $colorOffset++
                    if ($colorOffset -gt $colors.Count - 1) { $colorOffset = 0 }
                    $colorsMap[$nodeName] = $color
                }
            }

            $astTypeView = "$linePrefix$branch[$nodeName]: "
            $offsetDiff = $offset - $astTypeView.Length
            if ($offsetDiff -gt 0) { $astTypeView += " " * $offsetDiff }
            Write-Host "$astTypeView$text" -ForegroundColor $color

            $newPrefix = @($Prefix)
            if ($isLast) { $newPrefix += "   " } else { $newPrefix += "│  " }

            if ($hierarchy.Contains($child) -and $hierarchy[$child].Count -gt 0) {
                Visualize -Id $child -Prefix $newPrefix -Level ($Level + 1)
            }
        }
    }

    function TextPrepare($ast) {
        $text = $ast.Extent.Text
        if ($text.Length -gt 500) { $text = $text.Substring(0, 500) }
        $text = ($text -replace '\s+', ' ').Trim()
        if ($text.Length -gt 100) { $text = $text.Substring(0, 100) + "..." }
        return $text
    }

    $text = TextPrepare($ast)
    Write-Host "[$($ast.GetType().Name)] -> $text" -ForegroundColor White

    Visualize -id $ast
}

Show-AstTree -Path .\src\testFiles\test1.ps1


