.PHONY: demo try test reset

demo:            ## the full walkthrough, one command
	python3 -m safe_ops demo

try:             ## the walkthrough, but you make the approval call
	python3 -m safe_ops demo --interactive

test:            ## run the tests
	python3 -m unittest discover -s tests -v

reset:           ## clear state from step-by-step runs
	python3 -m safe_ops reset
