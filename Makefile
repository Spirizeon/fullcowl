.PHONY: seed demo test serve verify clean

seed:
	python3 -m fullcowl seed

demo:
	python3 -m fullcowl demo

test:
	python3 -m unittest discover -s tests -v

serve:
	python3 -m fullcowl serve

verify:
	@test -n "$(BUNDLE)" || (echo "usage: make verify BUNDLE=data/bundles/<case>" && exit 1)
	python3 -m fullcowl verify $(BUNDLE)

clean:
	rm -rf data
