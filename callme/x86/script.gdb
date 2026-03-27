file ./callme32
b callme_three
catch signal
r < payload
x/20x $ebp
x/10i $eip-20