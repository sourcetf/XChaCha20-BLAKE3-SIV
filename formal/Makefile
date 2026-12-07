COQC ?= coqc
VFILES := Encoding.v Commitment.v Counter.v
VOS := $(VFILES:.v=.vo)

all: $(VOS)

%.vo: %.v
	@$(COQC) -q $<

clean:
	rm -f *.vo *.glob *.vos *.vok .lia.cache

.PHONY: all clean
