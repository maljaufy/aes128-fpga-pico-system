//==============================================================================
// EECS 3216 Project - AES-128 CBC decryption on the DE10-Lite
//   Pico 2 W --UART--> frame parser --> ciphertext RAM --> AES-CBC --> VGA
// Everything runs on the 25 MHz pixel clock, so there is one clock domain.
//==============================================================================
module top_module #(
    parameter CLK_HZ         = 25_000_000,       // PLL output c0
    parameter BAUD           = 115_200,
    parameter TIMEOUT_CYCLES = CLK_HZ / 20,      // 50 ms
    parameter DRAIN_CYCLES   = CLK_HZ / 1000,    // 1 ms
    parameter LED_CYCLES     = CLK_HZ / 5,       // 200 ms LED stretch
    parameter [127:0] AES_KEY = 128'h2B7E151628AED2A6ABF7158809CF4F3C
)(
    input            MAX10_CLK1_50,
    input      [1:0] KEY,              // KEY[0] = reset
    input            UART_RX,          // GPIO[0], from Pico GP0
    output     [9:0] LEDR,             // 0 receiving, 1 busy, 2 done, 3 error
    output reg [3:0] VGA_R,
    output reg [3:0] VGA_G,
    output reg [3:0] VGA_B,
    output reg       VGA_HS,
    output reg       VGA_VS,
    output     [7:0] HEX0,             // AES round count (A = 10)
    output     [7:0] HEX1,
    output     [7:0] HEX2,
    output     [7:0] HEX3,
    output     [7:0] HEX4,
    output     [7:0] HEX5
);
    // ------------------------------------------------------- clock and reset
    wire clk;
    pll pll_inst (.inclk0(MAX10_CLK1_50), .c0(clk));

    reg [1:0] rst_pipe;
    always @(posedge clk) rst_pipe <= {rst_pipe[0], KEY[0]};
    wire rst = ~rst_pipe[1];

    // ------------------------------------------------------- UART and parser
    wire [7:0] rx_data;
    wire       rx_valid, rx_framing_error;

    uart_rx #(.CLKS_PER_BIT((CLK_HZ + BAUD/2) / BAUD)) u_uart (
        .clk(clk), .rst(rst), .rx(UART_RX),
        .data(rx_data), .valid(rx_valid), .framing_error(rx_framing_error)
    );

    wire         frame_start, frame_ok, frame_error, ct_we;
    wire [2:0]   frame_error_code;
    wire [15:0]  pt_len_header;
    wire [8:0]   ct_len;
    wire [127:0] iv;
    wire [7:0]   ct_waddr, ct_wdata;

    frame_parser #(
        .TIMEOUT_CYCLES(TIMEOUT_CYCLES), .DRAIN_CYCLES(DRAIN_CYCLES)
    ) u_parser (
        .clk(clk), .rst(rst),
        .rx_data(rx_data), .rx_valid(rx_valid), .rx_framing_error(rx_framing_error),
        .frame_start(frame_start), .frame_ok(frame_ok), .frame_error(frame_error),
        .error_code(frame_error_code), .pt_len(pt_len_header), .ct_len(ct_len),
        .iv(iv), .ct_we(ct_we), .ct_waddr(ct_waddr), .ct_wdata(ct_wdata)
    );

    // ------------------------------------------------------- buffers
    // Two ciphertext copies give the decryptor and the display a read port each.
    wire [7:0] dec_ct_raddr, dec_ct_rdata, vga_ct_raddr, vga_ct_rdata;
    wire       pt_we;
    wire [7:0] pt_waddr, pt_wdata, vga_pt_raddr, vga_pt_rdata;

    byte_ram ct_ram_dec (.clk(clk), .we(ct_we), .waddr(ct_waddr), .wdata(ct_wdata),
                         .raddr(dec_ct_raddr), .rdata(dec_ct_rdata));
    byte_ram ct_ram_vga (.clk(clk), .we(ct_we), .waddr(ct_waddr), .wdata(ct_wdata),
                         .raddr(vga_ct_raddr), .rdata(vga_ct_rdata));
    byte_ram pt_ram     (.clk(clk), .we(pt_we), .waddr(pt_waddr), .wdata(pt_wdata),
                         .raddr(vga_pt_raddr), .rdata(vga_pt_rdata));

    // ------------------------------------------------------- AES-CBC
    wire [3:0] state, round_count;
    wire [2:0] error_code;
    wire [8:0] pt_len;
    wire       ct_valid, receiving, busy, done, error;

    aes_cbc_control #(.AES_KEY(AES_KEY)) u_aes (
        .clk(clk), .rst(rst),
        .frame_start(frame_start), .frame_ok(frame_ok), .frame_error(frame_error),
        .frame_error_code(frame_error_code), .pt_len_header(pt_len_header),
        .ct_len(ct_len), .iv(iv),
        .ct_raddr(dec_ct_raddr), .ct_rdata(dec_ct_rdata),
        .pt_we(pt_we), .pt_waddr(pt_waddr), .pt_wdata(pt_wdata),
        .state(state), .error_code(error_code), .round_count(round_count),
        .pt_len(pt_len), .ct_valid(ct_valid),
        .receiving(receiving), .busy(busy), .done(done), .error(error)
    );

    // ------------------------------------------------------- LEDs and HEX
    wire led_receiving, led_busy;
    pulse_stretch #(.CYCLES(LED_CYCLES)) u_led0 (.clk(clk), .rst(rst), .in(receiving), .out(led_receiving));
    pulse_stretch #(.CYCLES(LED_CYCLES)) u_led1 (.clk(clk), .rst(rst), .in(busy),      .out(led_busy));

    assign LEDR = {6'b000000, error, done, led_busy, led_receiving};

    hex7seg u_hex0 (.value(round_count), .seg(HEX0));
    assign HEX1 = 8'hFF;
    assign HEX2 = 8'hFF;
    assign HEX3 = 8'hFF;
    assign HEX4 = 8'hFF;
    assign HEX5 = 8'hFF;

    // ------------------------------------------------------- VGA
    wire        hsync, vsync, disp_ena, text_hs, text_vs;
    wire [31:0] column32, row32;
    wire [11:0] rgb;

    vga_controller controller (
        .pixel_clk (clk),
        .reset_n   (~rst),
        .h_sync    (hsync),
        .v_sync    (vsync),
        .disp_ena  (disp_ena),
        .column    (column32),
        .row       (row32)
    );

    vga_text u_text (
        .clk(clk), .column(column32[9:0]), .row(row32[8:0]),
        .disp_ena(disp_ena), .h_sync_in(hsync), .v_sync_in(vsync),
        .state(state), .error_code(error_code), .iv(iv), .ct_len(ct_len),
        .pt_len(pt_len), .ct_valid(ct_valid), .pt_valid(done),
        .ct_raddr(vga_ct_raddr), .ct_rdata(vga_ct_rdata),
        .pt_raddr(vga_pt_raddr), .pt_rdata(vga_pt_rdata),
        .rgb(rgb), .h_sync(text_hs), .v_sync(text_vs)
    );

    always @(posedge clk) begin           // output registers (as in Lab 5)
        VGA_HS <= text_hs;
        VGA_VS <= text_vs;
        VGA_R  <= rgb[11:8];
        VGA_G  <= rgb[7:4];
        VGA_B  <= rgb[3:0];
    end
endmodule
