#!/usr/bin/env python3
'''
  To upload the data json and policy to OPA server.
  It needs:
  1) Path of the data or policy file to be uploaded
  2a) Path under v1/data/ on server in the case of data file
  2b) Path under v1/policies on server in the case of policy file 

'''
import argparse
import sys
import json
from opa_client.opa import OpaClient
import re

def parser_main():
    parser = argparse.ArgumentParser(
        description="To upload data/policy file to local OPA server"
    )
    parser.add_argument(
        "-d",
        "--data",
        type=argparse.FileType("r"),
        help="data file in json format",
    )
    parser.add_argument(
        "-p",
        "--policy",
        help="policy file in rego",
    )
    parser.add_argument(
        "-s",
        "--pathstr",
        required=True,
        help="path string on server for data/policy",
    )
    return parser


def open_connection() -> OpaClient:
    #client = OpaClient(host="127.0.0.1",port=8181,)
    client = OpaClient(host="https://127.0.0.1",port=8181,ssl=True,cert="/home/niteesh/opa/certs/niteesh.crt")
    print('{}'.format(client.check_connection()))
    return client

def close_connection(client: OpaClient):
    print('{}'.format(client.check_connection()))
    del client


def main():
    pr = parser_main()
    args = pr.parse_args()

    if not args.policy and  args.policy:
        print('data/policy file is required')
        sys.exit(1)
    
    cl = open_connection()

    if args.data:
        data=json.load(args.data)
        if not cl.update_or_create_opa_data(data, args.pathstr):
            print("data upload failed")

    if args.policy:
        #cl.delete_opa_policy(args.pathstr)
        f = open(args.policy, "r")
        policy_str = f.read()
        f.close()
       
        #pkg_name = re.findall(r"^\s*package\s*(\w+)", policy_str) 
        #print(f"current package name {pkg_name[0]}")

        pkg_found: bool = False
        allow_rule_found: bool = False

        lines = re.split("\n", policy_str)
        for line in lines:
            if re.match(r"^\s*package\s*\S+", line): 
                pkg_found = True

            if re.match(r"^\s*[default]*\s*allow\s*", line): 
                allow_rule_found = True

            if pkg_found and allow_rule_found:
                break

        if not (pkg_found and allow_rule_found) :
            print("invalid policy!")


        id="00000000-0000-0000-0000-52540c0d0221"

        modified_lines = lines = re.split("\n", policy_str)
        for i in range(len(lines)):
            m = re.match(r"^\s*package\s*(\S+)", lines[i])
            if m:
                pkg_name = m.group(1)
                modified_pkg_name = pkg_name + "_" + id.replace("-","_")
                modified_lines[i] = re.sub(r"^\s*package\s*(\S+)", f"package {modified_pkg_name}", lines[i])

        modified_policy_str = '\n'.join(modified_lines)

        if policy_str != modified_policy_str:
            print(modified_policy_str)

        #if not cl.update_opa_policy_fromstring(modified_policy_str,endpoint=str2):

        if not cl.update_opa_policy_fromfile(args.policy,endpoint=args.pathstr):
            print("policy file upload failed")
        #print(cl.get_policies_list())
        #print(cl.get_policies_info())

    close_connection(cl)

        

if __name__ == "__main__":
    main()
