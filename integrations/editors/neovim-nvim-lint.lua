-- Add to your Neovim config (requires mfussenegger/nvim-lint and pip install remmap)
local lint = require("lint")

lint.linters.remmap = {
  cmd = "remmap",
  stdin = true,
  append_fname = false,
  args = function()
    local rel = vim.fn.fnamemodify(vim.api.nvim_buf_get_name(0), ":.")
    return { "scan", "-", "--filename", rel, "--format", "json" }
  end,
  ignore_exitcode = true,
  parser = function(output)
    local ok, data = pcall(vim.json.decode, output)
    if not ok or type(data) ~= "table" or type(data.findings) ~= "table" then
      return {}
    end
    local sev_map = {
      critical = vim.diagnostic.severity.ERROR,
      high = vim.diagnostic.severity.ERROR,
      medium = vim.diagnostic.severity.WARN,
      low = vim.diagnostic.severity.INFO,
      info = vim.diagnostic.severity.HINT,
    }
    local diagnostics = {}
    for _, f in ipairs(data.findings) do
      local lnum = math.max(0, (tonumber(f.line) or 1) - 1)
      table.insert(diagnostics, {
        lnum = lnum,
        col = 0,
        severity = sev_map[(f.severity or "medium"):lower()] or vim.diagnostic.severity.WARN,
        source = "remmap",
        code = f.rule_id,
        message = string.format("[%s] %s: %s", f.rule_id or "REMMAP", f.title or "", f.message or ""),
      })
    end
    return diagnostics
  end,
}

for _, ft in ipairs({ "yaml", "json", "dockerfile", "markdown", "terraform", "sql", "toml" }) do
  lint.linters_by_ft[ft] = lint.linters_by_ft[ft] or {}
  table.insert(lint.linters_by_ft[ft], "remmap")
end
