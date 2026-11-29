// Parses the frame sent by the Pico (big-endian lengths):
//   AA 55 | pt_len[2] | IV[16] | ct_len[2] | ciphertext[ct_len] | checksum
//   checksum = XOR of all IV and ciphertext bytes
module frame_parser #(
    parameter MAX_CT         = 256,          // must match the 256-byte RAMs
    parameter TIMEOUT_CYCLES = 1_250_000,    // longest gap inside a frame
    parameter DRAIN_CYCLES   = 25_000        // quiet time required after an error
)(
    input              clk,
    input              rst,
    input      [7:0]   rx_data,
    input              rx_valid,
    input              rx_framing_error,
    output reg         frame_start,          // pulse: AA 55 seen
    output reg         frame_ok,             // pulse: complete, checksum good
    output reg         frame_error,          // pulse: frame rejected
    output reg [2:0]   error_code,
    output reg [15:0]  pt_len,
    output reg [8:0]   ct_len,
    output reg [127:0] iv,
    output reg         ct_we,
    output reg [7:0]   ct_waddr,
    output reg [7:0]   ct_wdata
);
    localparam [2:0] ERR_LENGTH = 3'd1, ERR_CHECKSUM = 3'd2,
                     ERR_TIMEOUT = 3'd3, ERR_UART = 3'd4;

    localparam [3:0] P_SYNC1 = 4'd0, P_SYNC2 = 4'd1, P_PTH = 4'd2, P_PTL = 4'd3,
                     P_IV = 4'd4, P_CTH = 4'd5, P_CTL = 4'd6, P_CT = 4'd7,
                     P_CHK = 4'd8, P_DRAIN = 4'd9;

    reg [3:0]  state;
    reg [31:0] timer;
    reg [8:0]  index;
    reg [7:0]  ct_len_hi;
    reg [7:0]  checksum;

    wire [15:0] len_now  = {ct_len_hi, rx_data};
    wire [15:0] pad_now  = len_now - pt_len;
    wire        len_bad  = (len_now == 16'd0) || (len_now > MAX_CT) ||
                           (len_now[3:0] != 4'd0) || (pt_len >= len_now) ||
                           (pad_now > 16'd16);
    wire        in_frame = (state >= P_PTH) && (state <= P_CHK);

    always @(posedge clk) begin
        frame_start <= 1'b0;
        frame_ok    <= 1'b0;
        frame_error <= 1'b0;
        ct_we       <= 1'b0;

        if (rst) begin
            state      <= P_SYNC1;
            timer      <= 32'd0;
            index      <= 9'd0;
            checksum   <= 8'd0;
            ct_len_hi  <= 8'd0;
            error_code <= 3'd0;
            pt_len     <= 16'd0;
            ct_len     <= 9'd0;
            iv         <= 128'd0;
            ct_waddr   <= 8'd0;
            ct_wdata   <= 8'd0;
        end else begin
            if (rx_valid || rx_framing_error) timer <= 32'd0;
            else                              timer <= timer + 32'd1;

            if (in_frame && rx_framing_error) begin
                frame_error <= 1'b1;
                error_code  <= ERR_UART;
                state       <= P_DRAIN;
            end else if (rx_valid) begin
                case (state)
                    P_SYNC1: if (rx_data == 8'hAA) state <= P_SYNC2;
                    P_SYNC2: begin
                        if (rx_data == 8'h55) begin
                            frame_start <= 1'b1;
                            checksum    <= 8'd0;
                            state       <= P_PTH;
                        end else if (rx_data != 8'hAA)
                            state <= P_SYNC1;
                    end
                    P_PTH: begin pt_len[15:8] <= rx_data; state <= P_PTL; end
                    P_PTL: begin
                        pt_len[7:0] <= rx_data;
                        index       <= 9'd0;
                        state       <= P_IV;
                    end
                    P_IV: begin
                        iv       <= {iv[119:0], rx_data};
                        checksum <= checksum ^ rx_data;
                        if (index == 9'd15) state <= P_CTH;
                        else                index <= index + 9'd1;
                    end
                    P_CTH: begin ct_len_hi <= rx_data; state <= P_CTL; end
                    P_CTL: begin
                        if (len_bad) begin
                            frame_error <= 1'b1;
                            error_code  <= ERR_LENGTH;
                            state       <= P_DRAIN;
                        end else begin
                            ct_len <= len_now[8:0];
                            index  <= 9'd0;
                            state  <= P_CT;
                        end
                    end
                    P_CT: begin
                        ct_we    <= 1'b1;
                        ct_waddr <= index[7:0];
                        ct_wdata <= rx_data;
                        checksum <= checksum ^ rx_data;
                        if (index == ct_len - 9'd1) state <= P_CHK;
                        else                        index <= index + 9'd1;
                    end
                    P_CHK: begin
                        if (rx_data == checksum) begin
                            frame_ok <= 1'b1;
                            state    <= P_SYNC1;
                        end else begin
                            frame_error <= 1'b1;
                            error_code  <= ERR_CHECKSUM;
                            state       <= P_DRAIN;
                        end
                    end
                    default: ;                       // P_DRAIN: discard
                endcase
            end else if (in_frame && timer >= TIMEOUT_CYCLES - 1) begin
                frame_error <= 1'b1;
                error_code  <= ERR_TIMEOUT;
                state       <= P_DRAIN;
            end else if (state == P_SYNC2 && timer >= TIMEOUT_CYCLES - 1) begin
                state <= P_SYNC1;
            end else if (state == P_DRAIN && !rx_framing_error &&
                         timer >= DRAIN_CYCLES - 1) begin
                state <= P_SYNC1;
            end
        end
    end
endmodule
