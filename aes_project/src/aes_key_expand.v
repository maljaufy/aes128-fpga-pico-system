// AES-128 key schedule: one round key per clock, 11 round keys stored.
module aes_key_expand (
    input              clk,
    input              rst,
    input              start,
    input      [127:0] key,
    input      [3:0]   round_sel,        // 0..10
    output     [127:0] round_key,
    output reg         done              // pulse when all keys are ready
);
    reg [127:0] rk [0:10];
    reg [127:0] prev;
    reg [3:0]   index;
    reg [7:0]   rcon;
    reg         running;

    // RotWord + SubWord on the last word of the previous round key
    wire [31:0] rot = {prev[23:0], prev[31:24]};
    wire [31:0] sub;

    genvar i;
    generate
        for (i = 0; i < 4; i = i + 1) begin : g_sbox
            aes_sbox u_sbox (.in(rot[8*i +: 8]), .out(sub[8*i +: 8]));
        end
    endgenerate

    wire [31:0] w0 = prev[127:96] ^ sub ^ {rcon, 24'h000000};
    wire [31:0] w1 = prev[ 95:64] ^ w0;
    wire [31:0] w2 = prev[ 63:32] ^ w1;
    wire [31:0] w3 = prev[ 31: 0] ^ w2;

    assign round_key = rk[round_sel];

    always @(posedge clk) begin
        done <= 1'b0;
        if (rst) begin
            running <= 1'b0;
            index   <= 4'd0;
            rcon    <= 8'h01;
            prev    <= 128'd0;
        end else if (start) begin
            rk[0]   <= key;
            prev    <= key;
            index   <= 4'd1;
            rcon    <= 8'h01;
            running <= 1'b1;
        end else if (running) begin
            rk[index] <= {w0, w1, w2, w3};
            prev      <= {w0, w1, w2, w3};
            rcon      <= {rcon[6:0], 1'b0} ^ (rcon[7] ? 8'h1b : 8'h00);
            if (index == 4'd10) begin
                running <= 1'b0;
                done    <= 1'b1;
            end else
                index <= index + 4'd1;
        end
    end
endmodule
