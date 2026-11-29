// Master FSM: AES-128 CBC decryption of the buffered ciphertext, followed by
// PKCS#7 validation and removal.
module aes_cbc_control #(
    parameter [127:0] AES_KEY = 128'h2B7E151628AED2A6ABF7158809CF4F3C
)(
    input              clk,
    input              rst,
    // from the frame parser
    input              frame_start,
    input              frame_ok,
    input              frame_error,
    input      [2:0]   frame_error_code,
    input      [15:0]  pt_len_header,
    input      [8:0]   ct_len,
    input      [127:0] iv,
    // ciphertext RAM read port
    output     [7:0]   ct_raddr,
    input      [7:0]   ct_rdata,
    // plaintext RAM write port
    output             pt_we,
    output     [7:0]   pt_waddr,
    output     [7:0]   pt_wdata,
    // status
    output reg [3:0]   state,
    output reg [2:0]   error_code,
    output reg [3:0]   round_count,     // rounds finished in the current block
    output reg [8:0]   pt_len,
    output reg         ct_valid,
    output             receiving,
    output             busy,
    output             done,
    output             error
);
    localparam [3:0] S_IDLE = 4'd0, S_RECEIVE = 4'd1, S_KEY_SETUP = 4'd2,
                     S_LOAD = 4'd3, S_INITIAL_ADD = 4'd4, S_INV_ROUNDS = 4'd5,
                     S_FINAL_ROUND = 4'd6, S_CBC_XOR = 4'd7, S_STORE = 4'd8,
                     S_UNPAD = 4'd9, S_DISPLAY = 4'd10, S_ERROR = 4'd11;

    localparam [2:0] ERR_PADDING = 3'd5;

    reg [4:0]   block_idx;
    reg [4:0]   count;
    reg [3:0]   round;
    reg [127:0] ct_block;      // current ciphertext block
    reg [127:0] chain;         // IV or previous ciphertext block
    reg [127:0] aes_state;
    reg [127:0] pt_block;      // last decrypted block (kept for unpadding)
    reg [127:0] pt_shift;      // shifted out to the plaintext RAM

    // ---------------------------------------------------------- key schedule
    wire         key_start = (state == S_RECEIVE) && frame_ok;
    wire         key_done;
    wire [3:0]   round_sel = (state == S_INITIAL_ADD) ? 4'd10 :
                             (state == S_INV_ROUNDS)  ? round : 4'd0;
    wire [127:0] round_key;

    aes_key_expand u_key (
        .clk(clk), .rst(rst), .start(key_start), .key(AES_KEY),
        .round_sel(round_sel), .round_key(round_key), .done(key_done)
    );

    // ---------------------------------------------------------- datapath
    wire [127:0] round_out;

    aes_inv_round u_round (
        .state_in(aes_state), .round_key(round_key),
        .final_round(state == S_FINAL_ROUND), .state_out(round_out)
    );

    // ---------------------------------------------------------- PKCS#7 check
    wire [7:0]  pad = pt_block[7:0];
    wire [15:0] pad_byte_bad;

    genvar k;
    generate
        for (k = 0; k < 16; k = k + 1) begin : g_pad
            // byte k counted from the end of the block
            assign pad_byte_bad[k] = (k < pad) && (pt_block[8*k +: 8] != pad);
        end
    endgenerate

    wire [8:0] unpadded_len = ct_len - {1'b0, pad};
    wire       pad_ok = (pad >= 8'd1) && (pad <= 8'd16) &&
                        (pad_byte_bad == 16'd0) &&
                        ({7'd0, unpadded_len} == pt_len_header);

    // ---------------------------------------------------------- RAM ports
    assign ct_raddr = {block_idx[3:0], count[3:0]};
    assign pt_we    = (state == S_STORE);
    assign pt_waddr = {block_idx[3:0], count[3:0]};
    assign pt_wdata = pt_shift[127:120];

    assign receiving = (state == S_RECEIVE);
    assign busy      = (state >= S_KEY_SETUP) && (state <= S_UNPAD);
    assign done      = (state == S_DISPLAY);
    assign error     = (state == S_ERROR);

    // ---------------------------------------------------------- FSM
    always @(posedge clk) begin
        if (rst) begin
            state       <= S_IDLE;
            error_code  <= 3'd0;
            round_count <= 4'd0;
            pt_len      <= 9'd0;
            ct_valid    <= 1'b0;
            block_idx   <= 5'd0;
            count       <= 5'd0;
            round       <= 4'd0;
            ct_block    <= 128'd0;
            chain       <= 128'd0;
            aes_state   <= 128'd0;
            pt_block    <= 128'd0;
            pt_shift    <= 128'd0;
        end else if (frame_start) begin          // a new frame replaces the old one
            state       <= S_RECEIVE;
            error_code  <= 3'd0;
            round_count <= 4'd0;
            pt_len      <= 9'd0;
            ct_valid    <= 1'b0;
        end else begin
            case (state)
                S_RECEIVE: begin
                    if (frame_error) begin
                        error_code <= frame_error_code;
                        state      <= S_ERROR;
                    end else if (frame_ok) begin
                        ct_valid <= 1'b1;
                        state    <= S_KEY_SETUP;
                    end
                end
                S_KEY_SETUP: begin
                    if (key_done) begin
                        chain     <= iv;
                        block_idx <= 5'd0;
                        count     <= 5'd0;
                        state     <= S_LOAD;
                    end
                end
                S_LOAD: begin                    // RAM data lags address by 1 clock
                    if (count != 5'd0) ct_block <= {ct_block[119:0], ct_rdata};
                    if (count == 5'd16) begin
                        count <= 5'd0;
                        state <= S_INITIAL_ADD;
                    end else
                        count <= count + 5'd1;
                end
                S_INITIAL_ADD: begin
                    aes_state   <= ct_block ^ round_key;      // round key 10
                    round       <= 4'd9;
                    round_count <= 4'd0;
                    state       <= S_INV_ROUNDS;
                end
                S_INV_ROUNDS: begin                          // round keys 9..1
                    aes_state   <= round_out;
                    round_count <= round_count + 4'd1;
                    if (round == 4'd1) state <= S_FINAL_ROUND;
                    else               round <= round - 4'd1;
                end
                S_FINAL_ROUND: begin                         // round key 0
                    aes_state   <= round_out;
                    round_count <= round_count + 4'd1;
                    state       <= S_CBC_XOR;
                end
                S_CBC_XOR: begin
                    pt_block <= aes_state ^ chain;
                    pt_shift <= aes_state ^ chain;
                    chain    <= ct_block;
                    count    <= 5'd0;
                    state    <= S_STORE;
                end
                S_STORE: begin
                    pt_shift <= {pt_shift[119:0], 8'h00};
                    if (count == 5'd15) begin
                        count <= 5'd0;
                        if (block_idx + 5'd1 == ct_len[8:4])
                            state <= S_UNPAD;
                        else begin
                            block_idx <= block_idx + 5'd1;
                            state     <= S_LOAD;
                        end
                    end else
                        count <= count + 5'd1;
                end
                S_UNPAD: begin
                    if (pad_ok) begin
                        pt_len <= unpadded_len;
                        state  <= S_DISPLAY;
                    end else begin
                        error_code <= ERR_PADDING;
                        state      <= S_ERROR;
                    end
                end
                default: ;      // IDLE, DISPLAY, ERROR: wait for the next frame
            endcase
        end
    end
endmodule
