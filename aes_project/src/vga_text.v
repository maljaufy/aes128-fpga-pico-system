// 80 x 30 text screen on 640 x 480 VGA. Replaces the Lab 5 rectangle logic and
// is driven by the Lab 5 vga_controller.
//
// Pipeline (2 clocks): pixel position -> RAM read -> font ROM -> colour.
// h_sync / v_sync / disp_ena are delayed by the same amount.
module vga_text (
    input              clk,
    input      [9:0]   column,
    input      [8:0]   row,
    input              disp_ena,
    input              h_sync_in,
    input              v_sync_in,
    // status from the decryptor
    input      [3:0]   state,
    input      [2:0]   error_code,
    input      [127:0] iv,
    input      [8:0]   ct_len,
    input      [8:0]   pt_len,
    input              ct_valid,
    input              pt_valid,
    // RAM read ports
    output     [7:0]   ct_raddr,
    input      [7:0]   ct_rdata,
    output     [7:0]   pt_raddr,
    input      [7:0]   pt_rdata,
    // video out
    output     [11:0]  rgb,
    output reg         h_sync,
    output reg         v_sync
);
    localparam [3:0] S_IDLE = 4'd0, S_RECEIVE = 4'd1,
                     S_DISPLAY = 4'd10, S_ERROR = 4'd11;
    localparam [1:0] K_TEXT = 2'd0, K_CT = 2'd1, K_PT = 2'd2;
    localparam [11:0] WHITE = 12'hFFF, YELLOW = 12'hFF0, CYAN = 12'h0FF,
                      GREEN = 12'h0F0, RED = 12'hF44;

    localparam [8*26-1:0] S_WAIT = "WAITING FOR DATA          ";
    localparam [8*26-1:0] S_RECV = "RECEIVING                 ";
    localparam [8*26-1:0] S_DEC = "DECRYPTING                ";
    localparam [8*26-1:0] S_DONE = "DONE - PADDING OK         ";
    localparam [8*26-1:0] S_ELEN = "ERROR - BAD LENGTH        ";
    localparam [8*26-1:0] S_ECHK = "ERROR - BAD CHECKSUM      ";
    localparam [8*26-1:0] S_ETIME = "ERROR - TIMEOUT           ";
    localparam [8*26-1:0] S_EUART = "ERROR - UART FRAMING      ";
    localparam [8*26-1:0] S_EPAD = "ERROR - BAD PADDING       ";
    localparam N_TITLE = 46;
    localparam [8*N_TITLE-1:0] T_TITLE = "EECS 3216  AES-128 CBC DECRYPTION ON DE10-LITE";
    localparam N_STAT = 7;
    localparam [8*N_STAT-1:0] T_STAT = "STATUS:";
    localparam N_IV = 9;
    localparam [8*N_IV-1:0] T_IV = "IV (HEX):";
    localparam N_CT = 17;
    localparam [8*N_CT-1:0] T_CT = "CIPHERTEXT (HEX):";
    localparam N_PT = 18;
    localparam [8*N_PT-1:0] T_PT = "PLAINTEXT (ASCII):";
    localparam N_KEY = 11;
    localparam [8*N_KEY-1:0] T_KEY = "KEY0: RESET";

    // ---------------------------------------------------------- stage 0
    wire [6:0] cx   = column[9:3];               // character column 0..79
    wire [4:0] cy   = row[8:4];                  // character row    0..29

    // value area starts at column 8
    wire [6:0] rel  = cx - 7'd8;
    // ciphertext: two 16-byte blocks per line with one space between them
    wire       ct_col = (cx >= 7'd8) && (cx < 7'd73) && (rel != 7'd32);
    wire [6:0] nib  = (rel > 7'd32) ? rel - 7'd1 : rel;
    wire [4:0] ct_line = cy - 5'd9;
    wire [4:0] pt_line = cy - 5'd19;

    assign ct_raddr = {ct_line[2:0], nib[5:1]};  // 32 bytes per line
    assign pt_raddr = {pt_line[1:0], rel[5:0]};  // 64 characters per line

    function [7:0] hex_char;
        input [3:0] n;
        begin
            if (n < 4'd10) hex_char = 8'h30 + {4'd0, n};
            else           hex_char = 8'h37 + {4'd0, n};     // 'A'..'F'
        end
    endfunction

    reg [8*26-1:0] status_text;
    reg [11:0]     status_color;
    always @(*) begin
        status_color = WHITE;
        case (state)
            S_IDLE:    status_text = S_WAIT;
            S_RECEIVE: status_text = S_RECV;
            S_DISPLAY: begin status_text = S_DONE; status_color = GREEN; end
            S_ERROR: begin
                status_color = RED;
                case (error_code)
                    3'd1:    status_text = S_ELEN;
                    3'd2:    status_text = S_ECHK;
                    3'd3:    status_text = S_ETIME;
                    3'd4:    status_text = S_EUART;
                    default: status_text = S_EPAD;
                endcase
            end
            default:   status_text = S_DEC;
        endcase
    end

    // IV nibble under the beam (nibble 0 = most significant)
    wire [127:0] iv_shifted = iv << {rel[4:0], 2'b00};

    reg [7:0]  text_char;
    reg [1:0]  kind;
    reg [11:0] color;
    always @(*) begin
        text_char = 8'h20;
        kind      = K_TEXT;
        color     = WHITE;
        if (cy == 5'd1) begin
            color = YELLOW;
            if (cx >= 7'd2 && cx < 2 + N_TITLE) text_char = T_TITLE[8*(N_TITLE+1-cx) +: 8];
        end else if (cy == 5'd3) begin
            if (cx >= 7'd2 && cx < 2 + N_STAT) begin
                color     = CYAN;
                text_char = T_STAT[8*(N_STAT+1-cx) +: 8];
            end else if (cx >= 7'd10 && cx < 7'd36) begin
                color     = status_color;
                text_char = status_text[8*(35-cx) +: 8];
            end
        end else if (cy == 5'd5) begin
            color = CYAN;
            if (cx >= 7'd2 && cx < 2 + N_IV) text_char = T_IV[8*(N_IV+1-cx) +: 8];
        end else if (cy == 5'd6) begin
            if (ct_valid && cx >= 7'd8 && cx < 7'd40)
                text_char = hex_char(iv_shifted[127:124]);
        end else if (cy == 5'd8) begin
            color = CYAN;
            if (cx >= 7'd2 && cx < 2 + N_CT) text_char = T_CT[8*(N_CT+1-cx) +: 8];
        end else if (cy >= 5'd9 && cy <= 5'd16) begin
            if (ct_valid && ct_col && ({1'b0, ct_raddr} < ct_len))
                kind = K_CT;
        end else if (cy == 5'd18) begin
            color = CYAN;
            if (cx >= 7'd2 && cx < 2 + N_PT) text_char = T_PT[8*(N_PT+1-cx) +: 8];
        end else if (cy >= 5'd19 && cy <= 5'd22) begin
            color = GREEN;
            if (pt_valid && cx >= 7'd8 && cx < 7'd72 && ({1'b0, pt_raddr} < pt_len))
                kind = K_PT;
        end else if (cy == 5'd28) begin
            color = CYAN;
            if (cx >= 7'd2 && cx < 2 + N_KEY) text_char = T_KEY[8*(N_KEY+1-cx) +: 8];
        end
    end

    // ---------------------------------------------------------- stage 1
    reg [7:0]  text_char_1;
    reg [1:0]  kind_1;
    reg        nib_low_1;
    reg [11:0] color_1;
    reg [2:0]  xbit_1;
    reg [3:0]  line_1;
    reg        de_1, hs_1, vs_1;

    always @(posedge clk) begin
        text_char_1 <= text_char;
        kind_1      <= kind;
        nib_low_1   <= nib[0];
        color_1     <= color;
        xbit_1      <= column[2:0];
        line_1      <= row[3:0];
        de_1        <= disp_ena;
        hs_1        <= h_sync_in;
        vs_1        <= v_sync_in;
    end

    wire printable = (pt_rdata >= 8'h20) && (pt_rdata <= 8'h7E);
    wire [7:0] char_1 =
        (kind_1 == K_CT) ? hex_char(nib_low_1 ? ct_rdata[3:0] : ct_rdata[7:4]) :
        (kind_1 == K_PT) ? (printable ? pt_rdata : 8'h2E) :
        text_char_1;

    wire [7:0] font_bits;
    font_rom u_font (.clk(clk), .char_code(char_1[6:0]), .line(line_1), .bits(font_bits));

    // ---------------------------------------------------------- stage 2
    reg [11:0] color_2;
    reg [2:0]  xbit_2;
    reg        de_2;

    always @(posedge clk) begin
        color_2 <= color_1;
        xbit_2  <= xbit_1;
        de_2    <= de_1;
        h_sync  <= hs_1;
        v_sync  <= vs_1;
    end

    wire pixel_on = font_bits[3'd7 - xbit_2];
    assign rgb = (de_2 && pixel_on) ? color_2 : 12'h000;
endmodule
