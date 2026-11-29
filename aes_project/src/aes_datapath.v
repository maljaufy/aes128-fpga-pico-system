// Combinational AES-128 inverse round.
// Byte 0 of a block (first byte received) is bits [127:120]; bytes fill the
// AES state column by column.

module aes_inv_shift_rows (
    input  [127:0] in,
    output [127:0] out
);
    // output bytes 0..15 taken from input bytes:
    // 0 13 10 7 | 4 1 14 11 | 8 5 2 15 | 12 9 6 3
    assign out = { in[127:120], in[ 23: 16], in[ 47: 40], in[ 71: 64],
                   in[ 95: 88], in[119:112], in[ 15:  8], in[ 39: 32],
                   in[ 63: 56], in[ 87: 80], in[111:104], in[  7:  0],
                   in[ 31: 24], in[ 55: 48], in[ 79: 72], in[103: 96] };
endmodule

module aes_inv_mix_column (
    input  [31:0] in,
    output [31:0] out
);
    function [7:0] xtime;                       // multiply by 2 in GF(2^8)
        input [7:0] a;
        begin
            xtime = {a[6:0], 1'b0} ^ (a[7] ? 8'h1b : 8'h00);
        end
    endfunction

    wire [7:0] a0 = in[31:24], a1 = in[23:16], a2 = in[15:8], a3 = in[7:0];

    wire [7:0] a0x2 = xtime(a0), a0x4 = xtime(a0x2), a0x8 = xtime(a0x4);
    wire [7:0] a1x2 = xtime(a1), a1x4 = xtime(a1x2), a1x8 = xtime(a1x4);
    wire [7:0] a2x2 = xtime(a2), a2x4 = xtime(a2x2), a2x8 = xtime(a2x4);
    wire [7:0] a3x2 = xtime(a3), a3x4 = xtime(a3x2), a3x8 = xtime(a3x4);

    // x9 = 8+1, xB = 8+2+1, xD = 8+4+1, xE = 8+4+2
    wire [7:0] a0m9 = a0x8 ^ a0,        a0mb = a0x8 ^ a0x2 ^ a0,
               a0md = a0x8 ^ a0x4 ^ a0, a0me = a0x8 ^ a0x4 ^ a0x2;
    wire [7:0] a1m9 = a1x8 ^ a1,        a1mb = a1x8 ^ a1x2 ^ a1,
               a1md = a1x8 ^ a1x4 ^ a1, a1me = a1x8 ^ a1x4 ^ a1x2;
    wire [7:0] a2m9 = a2x8 ^ a2,        a2mb = a2x8 ^ a2x2 ^ a2,
               a2md = a2x8 ^ a2x4 ^ a2, a2me = a2x8 ^ a2x4 ^ a2x2;
    wire [7:0] a3m9 = a3x8 ^ a3,        a3mb = a3x8 ^ a3x2 ^ a3,
               a3md = a3x8 ^ a3x4 ^ a3, a3me = a3x8 ^ a3x4 ^ a3x2;

    assign out[31:24] = a0me ^ a1mb ^ a2md ^ a3m9;
    assign out[23:16] = a0m9 ^ a1me ^ a2mb ^ a3md;
    assign out[15: 8] = a0md ^ a1m9 ^ a2me ^ a3mb;
    assign out[ 7: 0] = a0mb ^ a1md ^ a2m9 ^ a3me;
endmodule

// InvShiftRows -> InvSubBytes -> AddRoundKey -> InvMixColumns
// (InvMixColumns is skipped in the final round)
module aes_inv_round (
    input  [127:0] state_in,
    input  [127:0] round_key,
    input          final_round,
    output [127:0] state_out
);
    wire [127:0] shifted, subbed, added, mixed;

    aes_inv_shift_rows u_shift (.in(state_in), .out(shifted));

    genvar i;
    generate
        for (i = 0; i < 16; i = i + 1) begin : g_sbox
            aes_inv_sbox u_sbox (.in(shifted[8*i +: 8]), .out(subbed[8*i +: 8]));
        end
    endgenerate

    assign added = subbed ^ round_key;

    genvar c;
    generate
        for (c = 0; c < 4; c = c + 1) begin : g_mix
            aes_inv_mix_column u_mix (.in(added[32*c +: 32]), .out(mixed[32*c +: 32]));
        end
    endgenerate

    assign state_out = final_round ? added : mixed;
endmodule
