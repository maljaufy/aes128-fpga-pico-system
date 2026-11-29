// 8N1 UART receiver. Samples each bit at its centre.
module uart_rx #(
    parameter CLKS_PER_BIT = 217           // 25 MHz / 115200
)(
    input            clk,
    input            rst,
    input            rx,
    output reg [7:0] data,
    output reg       valid,                // 1-clock pulse: data is good
    output reg       framing_error         // 1-clock pulse: stop bit was low
);
    localparam [2:0] IDLE = 3'd0, START = 3'd1, DATA = 3'd2,
                     STOP = 3'd3, WAIT_HIGH = 3'd4;

    reg        rx_meta, rx_s;              // 2-FF synchroniser
    reg [2:0]  state;
    reg [15:0] count;
    reg [2:0]  bit_idx;
    reg [7:0]  shift;

    always @(posedge clk) begin
        rx_meta <= rx;
        rx_s    <= rx_meta;
    end

    always @(posedge clk) begin
        valid         <= 1'b0;
        framing_error <= 1'b0;
        if (rst) begin
            state   <= WAIT_HIGH;          // never start in the middle of a byte
            count   <= 16'd0;
            bit_idx <= 3'd0;
            shift   <= 8'd0;
            data    <= 8'd0;
        end else begin
            case (state)
                IDLE: begin
                    count <= 16'd0;
                    if (!rx_s) state <= START;
                end
                START: begin
                    if (count == CLKS_PER_BIT/2 - 1) begin
                        count   <= 16'd0;
                        bit_idx <= 3'd0;
                        if (!rx_s) state <= DATA;
                        else       state <= IDLE;      // glitch
                    end else
                        count <= count + 16'd1;
                end
                DATA: begin
                    if (count == CLKS_PER_BIT - 1) begin
                        count <= 16'd0;
                        shift <= {rx_s, shift[7:1]};   // LSB first
                        if (bit_idx == 3'd7) state <= STOP;
                        else                 bit_idx <= bit_idx + 3'd1;
                    end else
                        count <= count + 16'd1;
                end
                STOP: begin
                    if (count == CLKS_PER_BIT - 1) begin
                        count <= 16'd0;
                        if (rx_s) begin
                            data  <= shift;
                            valid <= 1'b1;
                            state <= IDLE;
                        end else begin
                            framing_error <= 1'b1;
                            state         <= WAIT_HIGH;
                        end
                    end else
                        count <= count + 16'd1;
                end
                WAIT_HIGH: if (rx_s) state <= IDLE;
                default: state <= WAIT_HIGH;
            endcase
        end
    end
endmodule
