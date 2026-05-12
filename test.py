def target_function():
    print("Step 1")
    a = 10
    b = 20
    print("Step 2")
    c = a + b
    print("Step 3")
    return c

def target_function2():
    """This is a docstring."""
    global counter
    counter = 1
    print("Start")
    counter += 1
    print("End")

if __name__ == "__main__":
    print(target_function())
    target_function2()
    print(counter)
