file ./callme
b pwnme
b usefulGadgets
catch signal
display/20i $rip-10
display/10x $rsp-5
display/i $rdi
display/i $rsi
display/i $rdx

r < payload