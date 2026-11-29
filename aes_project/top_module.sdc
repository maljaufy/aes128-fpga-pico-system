create_clock -name clk50 -period 20.000 [get_ports {MAX10_CLK1_50}]
derive_pll_clocks
derive_clock_uncertainty

# asynchronous inputs and slow outputs
set_false_path -from [get_ports {KEY[*] UART_RX}] -to *
set_false_path -from * -to [get_ports {LEDR[*] HEX*[*] VGA_*}]
