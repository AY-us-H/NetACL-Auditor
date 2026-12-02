import streamlit as st
from ipaddress import IPv4Address

# function to parse an address from the ACL rule tokens
def parse_address(tokens, position):
    if position >= len(tokens):
        raise ValueError("Missing address.")

    if tokens[position].lower() == "any":
        return {"type": "any"}, position + 1

    # checks for "current token is host" followed by an IPv4 address and returns a dictionary with the type and address, along with the next position in the token list
    if tokens[position].lower() == "host":
        if position + 1 >= len(tokens):
            raise ValueError("Missing IPv4 address after 'host'.")

        address = IPv4Address(tokens[position + 1])

        return {"type": "host", "address": str(address)}, position + 2

    # checks for "current token is an IPv4 address" followed by a wildcard mask and returns a dictionary with the type, address, and wildcard, advances the position by 2
    if position + 1 >= len(tokens):
        raise ValueError("Expected an IPv4 address followed by a wildcard mask.")

    address = IPv4Address(tokens[position])
    wildcard = IPv4Address(tokens[position + 1])

    return {
        "type": "wildcard",
        "address": str(address),
        "wildcard": str(wildcard),
    }, position + 2

st.title("NetACL Auditor")
st.write("Check how a Cisco access control list treats a traffic flow.")

# multiple lines of text input for ACL
acl_text = st.text_area(
    "Enter your ACL",
    value=(
        "permit tcp 192.168.1.0 0.0.0.255 host 10.0.0.10 eq 443\n"
        "deny ip any any"
    ),
    height=150,
)

source_ip = st.text_input("Source IP address", value="192.168.1.25")
destination_ip = st.text_input("Destination IP address", value="10.0.0.10")
destination_port = st.number_input("Destination port", min_value=0, max_value=65535, value=443)

if st.button("Check traffic"):
    try:
        source_address = IPv4Address(source_ip.strip())  #.strip() removes leading/trailing whitespace
        destination_address = IPv4Address(destination_ip.strip())
    except ValueError:
        st.error("Enter valid IPv4 addresses for both source and destination.")
    else:
        st.success("Both IP addresses are valid.")
        st.write("Source IP:", str(source_address))
        st.write("Destination IP:", str(destination_address))
        st.write("Destination port:", destination_port)   

        acl_rules = []

        for line in acl_text.splitlines():
            rule = line.strip()

            if rule:
                acl_rules.append(rule)

        if not acl_rules:
            st.error("Enter at least one ACL rule.")
        else:
            for rule in acl_rules:
                tokens = rule.split()

                if len(tokens) < 4:
                    st.error(f"Rule is incomplete: {rule}")
                    continue

                action = tokens[0].lower()
                protocol = tokens[1].lower()

                if action not in ("permit", "deny"):
                    st.error(f"Unsupported action: {action}")
                    continue

                if protocol not in ("ip", "tcp", "udp", "icmp"):
                    st.error(f"Unsupported protocol: {protocol}")
                    continue

                st.write("Action:", action, "| Protocol:", protocol)

                try:
                    source, next_position = parse_address(tokens, 2)
                    destination, next_position = parse_address(
                        tokens, next_position
                    )
                except ValueError as error:
                    st.error(f"{rule}: {error}")
                    continue

                st.write("Source:", source)
                st.write("Destination:", destination)
                st.write("Next token index:", next_position)
            
            st.write("ACL rules:", acl_rules)