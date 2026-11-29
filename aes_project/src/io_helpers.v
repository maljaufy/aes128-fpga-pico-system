// Keeps a short event visible on an LED.
module pulse_stretch #(
    parameter CYCLES = 5_000_000
)(
    input  clk,
    input  rst,
    input  in,
    output out
);
    reg [31:0] count;

    always @(posedge clk) begin
        if (rst)                 count <= 32'd0;
        else if (in)             count <= CYCLES;
        else if (count != 32'd0) count <= count - 32'd1;
    end

    assign out = in | (count != 32'd0);
endmodule

// Hex digit on a DE10-Lite display (active low, {dp,g,f,e,d,c,b,a}).
module hex7seg (
    input      [3:0] value,
    output reg [7:0] seg
);
    always @(*) begin
        case (value)
            4'h0: seg = 8'hC0;  4'h1: seg = 8'hF9;  4'h2: seg = 8'hA4;  4'h3: seg = 8'hB0;
            4'h4: seg = 8'h99;  4'h5: seg = 8'h92;  4'h6: seg = 8'h82;  4'h7: seg = 8'hF8;
            4'h8: seg = 8'h80;  4'h9: seg = 8'h90;  4'hA: seg = 8'h88;  4'hB: seg = 8'h83;
            4'hC: seg = 8'hC6;  4'hD: seg = 8'hA1;  4'hE: seg = 8'h86;  4'hF: seg = 8'h8E;
            default: seg = 8'hFF;
        endcase
    end
endmodule
