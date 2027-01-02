-- One hundred consecutive rows, including fixed-width and numeric columns.
sysbench.cmdline.options = {
  table_size = {"Rows in sbtest1", 100000},
  tables = {"Number of tables (one)", 1}
}

function thread_init()
  drv = sysbench.sql.driver()
  con = drv:connect()
end

function event()
  local id = sysbench.rand.uniform(1, sysbench.opt.table_size - 99)
  con:query(string.format("SELECT id,k,c,pad FROM sbtest1 WHERE id BETWEEN %d AND %d", id, id + 99))
end

function thread_done()
  con:disconnect()
end
