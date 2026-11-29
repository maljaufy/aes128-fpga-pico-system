`timescale 1ns/1ps
// Self-checking testbench: one good two-block frame, then a bad checksum.
module tb_top_module;
    localparam BIT_NS  = 8680;                       // 217 clocks of 40 ns
    localparam N       = 55;                         // frame bytes
    localparam L       = 21;                         // plaintext bytes
    localparam [8*N-1:0] FRAME = 440'haa550015000102030405060708090a0b0c0d0e0f0020f044d6533ea69dabcd57ee5bc6d147f29b96090b37ecfdea0d6ed098c030dabb6b;
    localparam [8*L-1:0] MSG   = "Hello DE10-Lite, CBC!";

    reg        clk = 1'b0;
    reg  [1:0] key = 2'b10;                          // start in reset
    reg        rx  = 1'b1;
    wire [9:0] ledr;
    wire [3:0] r, g, b;
    wire       hs, vs;
    wire [7:0] hex0, hex1, hex2, hex3, hex4, hex5;
    integer    i, errors = 0;

    always #20 clk = ~clk;

    top_module dut (
        .MAX10_CLK1_50(clk), .KEY(key), .UART_RX(rx), .LEDR(ledr),
        .VGA_R(r), .VGA_G(g), .VGA_B(b), .VGA_HS(hs), .VGA_VS(vs),
        .HEX0(hex0), .HEX1(hex1), .HEX2(hex2), .HEX3(hex3), .HEX4(hex4), .HEX5(hex5)
    );

    task send_byte(input [7:0] value);
        integer k;
        begin
            rx = 1'b0;  #(BIT_NS);
            for (k = 0; k < 8; k = k + 1) begin rx = value[k];  #(BIT_NS); end
            rx = 1'b1;  #(BIT_NS);
        end
    endtask

    initial begin
        #400 key = 2'b11;
        #(BIT_NS * 2);

        for (i = 0; i < N; i = i + 1) send_byte(FRAME[8*(N-1-i) +: 8]);
        #100000;
        if (dut.state !== 4'd10 || dut.pt_len !== L) begin
            errors = errors + 1;
            $display("FAIL: state=%0d error=%0d length=%0d", dut.state, dut.error_code, dut.pt_len);
        end
        for (i = 0; i < L; i = i + 1)
            if (dut.pt_ram.mem[i] !== MSG[8*(L-1-i) +: 8]) begin
                errors = errors + 1;
                $display("FAIL: plaintext byte %0d = %h", i, dut.pt_ram.mem[i]);
            end

        #2000000;                                    // gap between frames
        for (i = 0; i < N - 1; i = i + 1) send_byte(FRAME[8*(N-1-i) +: 8]);
        send_byte(FRAME[7:0] ^ 8'h01);
        #100000;
        if (dut.state !== 4'd11 || dut.error_code !== 3'd2) begin
            errors = errors + 1;
            $display("FAIL: bad checksum not reported");
        end

        if (errors == 0) $display("ALL TESTS PASSED");
        else             $display("%0d ERRORS", errors);
        $stop;
    end
endmodule
