COQC ?= coqc
# Order matters: Blake3Vectors and Blake3Tree Require Blake3.
VFILES := Encoding.v Commitment.v Counter.v Blake3.v Blake3Struct.v Blake3Vectors.v Blake3Tree.v
VOS := $(VFILES:.v=.vo)

all: $(VOS)

%.vo: %.v
	@$(COQC) -q $<

clean:
	rm -f *.vo *.glob *.vos *.vok .lia.cache

.PHONY: all clean
