// Simulation stand-in for the PLL. Do NOT add this file to the Quartus design.
// The testbench drives the input at 25 MHz, so the clock passes straight through.
module pll (input inclk0, output c0);
    assign c0 = inclk0;
endmodule
