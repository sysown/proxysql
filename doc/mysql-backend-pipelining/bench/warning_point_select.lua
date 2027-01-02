-- One point lookup per event. Warning and clean values share a query digest.
sysbench.cmdline.options = {
  table_size = {"Rows in sbtest1", 100000},
  tables = {"Number of tables (one)", 1},
  warning_pct = {"Percentage of reads generating a warning", 10}
}

function thread_init()
  drv = sysbench.sql.driver()
  con = drv:connect()
end

function event()
  local id = sysbench.rand.uniform(1, sysbench.opt.table_size)
  local value = '0'
  if sysbench.rand.uniform(1, 100) <= sysbench.opt.warning_pct then
    value = 'invalid'
  end
  con:query(string.format("SELECT c, CAST('%s' AS UNSIGNED) FROM sbtest1 WHERE id=%d", value, id))
end

function thread_done()
  con:disconnect()
end
