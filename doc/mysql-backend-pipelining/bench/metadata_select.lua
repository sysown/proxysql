-- Like oltp_point_select, with a configurable result shape.
sysbench.cmdline.options = {
  table_size = {"Rows in sbtest1", 100000},
  tables = {"Number of tables (one)", 1},
  result_rows = {"Rows per result", 1},
  result_columns = {"Columns per result", 1}
}

function thread_init()
  drv = sysbench.sql.driver()
  con = drv:connect()
  prefix = "SELECT c" .. string.rep(",k", sysbench.opt.result_columns - 1) .. " FROM sbtest1 WHERE id"
end

function event()
  local n = sysbench.opt.result_rows
  local id = sysbench.rand.uniform(1, sysbench.opt.table_size - math.max(0, n - 1))
  if n == 0 then id = id + sysbench.opt.table_size end
  if n <= 1 then
    con:query(prefix .. "=" .. id)
  else
    con:query(prefix .. " BETWEEN " .. id .. " AND " .. (id + n - 1))
  end
end

function thread_done()
  con:disconnect()
end
