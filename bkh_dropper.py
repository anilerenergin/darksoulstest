import time
import struct
import ctypes
import pymem
import pymem.pattern
import pymem.process
from pymem.exception import ProcessNotFound
import re

# --- Constants & AOBs ---
BKH_ID = 1105000
BKH_CATEGORY = 0
BK_DEATH_FLAG = 11200816

def aob_to_regex(aob_str):
    parts = []
    for token in aob_str.split():
        if token == "?" or token == "??":
            parts.append(b".")
        else:
            parts.append(re.escape(bytes([int(token, 16)])))
    return b"(?s)" + b"".join(parts)

# Regex patterns for pymem
BASE_PTR_AOB = aob_to_regex("48 8B 05 ? ? ? ? 48 85 C0 ? ? F3 0F 58 80 AC 00 00 00")
ITEM_ADDR_AOB = aob_to_regex("48 89 5C 24 18 89 54 24 10 55 56 57 41 54 41 55 41 56 41 57 48 8D 6C 24 ?")
INVENTORY_DATA_AOB = aob_to_regex("48 8B 05 ? ? ? ? 48 85 C0 ? ? F3 0F 58 80 AC 00 00 00")
FLAGS_AOB = aob_to_regex("48 8B 0D ? ? ? ? 99 33 C2 45 33 C0 2B C2 8D 50 F6")

# Assembly Payload (86 bytes)
PAYLOAD_HEX = (
    "ba fe fe fe fe"          # mov edx, category
    "41 b9 fe fe fe fe"       # mov r9d, quantity
    "41 b8 fe fe fe fe"       # mov r8d, id
    "41 bc fe fe fe fe"       # mov r12d, ?
    "48 a1 fe fe fe fe fe fe fe fe" # movabs rax, pBasePtr
    "c6 44 24 38 01"
    "40 88 7c 24 30"
    "c6 44 24 28 01"
    "4c 8b 78 10"
    "c6 44 24 20 01"
    "49 8d 8f 80 02 00 00"
    "48 83 ec 38"
    "49 be fe fe fe fe fe fe fe fe" # movabs r14, pItemAddr
    "41 ff d6"
    "48 83 c4 38"
    "c3"
).replace("fe", "00").replace(" ", "")

PAYLOAD_BYTES = bytearray(bytes.fromhex(PAYLOAD_HEX))

def get_event_flag_offset(flag_id):
    id_str = f"{flag_id:08d}"
    group = id_str[0]
    area = id_str[1:4]
    section = int(id_str[4])
    number = int(id_str[5:8])
    
    groups = {"0": 0x00000, "1": 0x00500, "5": 0x05F00, "6": 0x0B900, "7": 0x11300}
    areas = {
        "000": 0, "100": 1, "101": 2, "102": 3, "110": 4,
        "120": 5, "121": 6, "130": 7, "131": 8, "132": 9,
        "140": 10, "141": 11, "150": 12, "151": 13, "160": 14,
        "170": 15, "180": 16, "181": 17
    }
    
    offset = groups[group]
    offset += areas[area] * 0x500
    offset += section * 128
    offset += (number - (number % 32)) // 8
    
    mask = 0x80000000 >> (number % 32)
    return offset, mask

def resolve_pointer_path(pm, base_addr, offsets):
    addr = pm.read_ulonglong(base_addr)
    for i, offset in enumerate(offsets):
        if i == len(offsets) - 1:
            addr = addr + offset
        else:
            addr = pm.read_ulonglong(addr + offset)
    return addr

def get_relative_address(pm, module, pattern, offset_inst, next_inst):
    addr = pymem.pattern.pattern_scan_module(pm.process_handle, module, pattern)
    if not addr: return None
    rel = pm.read_int(addr + offset_inst)
    return addr + next_inst + rel

def check_bkh_in_inventory(pm, inventory_base):
    try:
        # Resolve pointer path [0, 0x10, 0x3B8]
        inv_addr = resolve_pointer_path(pm, inventory_base, [0, 0x10, 0x3B8])
        # Read 2048 items, each 0x1C bytes
        inv_data = pm.read_bytes(inv_addr, 2048 * 0x1C)
        
        for i in range(2048):
            offset = i * 0x1C
            category = struct.unpack("<I", inv_data[offset:offset+4])[0] >> 28
            item_id = struct.unpack("<I", inv_data[offset+4:offset+8])[0]
            
            # Check for BKH +0 to +5
            if category == BKH_CATEGORY and item_id in range(BKH_ID, BKH_ID + 6):
                return True
        return False
    except Exception as e:
        return False

def check_event_flag(pm, flags_base, flag_id):
    try:
        flags_addr = resolve_pointer_path(pm, flags_base, [0, 0])
        offset, mask = get_event_flag_offset(flag_id)
        val = pm.read_int(flags_addr + offset)
        return (val & mask) != 0
    except Exception as e:
        return False

def drop_bkh(pm, base_ptr, item_addr):
    print("Injecting BKH into inventory...")
    # Get values to write
    pBasePtr_resolved = pm.read_ulonglong(base_ptr)
    pItemAddr_resolved = item_addr  # Absolute AOB, no pointer deref needed

    # Build payload
    payload = bytearray(PAYLOAD_BYTES)
    payload[0x1:0x5] = struct.pack("<I", BKH_CATEGORY)
    payload[0x7:0xB] = struct.pack("<I", 1)
    payload[0xD:0x11] = struct.pack("<I", BKH_ID)
    payload[0x19:0x21] = struct.pack("<Q", pBasePtr_resolved)
    payload[0x46:0x4E] = struct.pack("<Q", pItemAddr_resolved)

    # Inject and run
    alloc_addr = pm.allocate(len(payload))
    pm.write_bytes(alloc_addr, bytes(payload), len(payload))
    pm.start_thread(alloc_addr)
    
    # Optional: wait a moment then free memory
    time.sleep(0.1)
    pm.free(alloc_addr)

def main():
    print("Waiting for Dark Souls Remastered...")
    pm = None
    while pm is None:
        try:
            pm = pymem.Pymem("DarkSoulsRemastered.exe")
        except ProcessNotFound:
            time.sleep(1)

    print("Connected to Dark Souls Remastered!")
    module = pymem.process.module_from_name(pm.process_handle, "DarkSoulsRemastered.exe")
    
    print("Scanning memory signatures...")
    base_ptr = get_relative_address(pm, module, BASE_PTR_AOB, 3, 7)
    item_addr = pymem.pattern.pattern_scan_module(pm.process_handle, module, ITEM_ADDR_AOB)
    inventory_base = get_relative_address(pm, module, INVENTORY_DATA_AOB, 3, 7)
    flags_base = get_relative_address(pm, module, FLAGS_AOB, 3, 7)
    
    if not all([base_ptr, item_addr, inventory_base, flags_base]):
        print("Failed to find one or more signatures. Game version mismatch?")
        return
        
    print("All signatures found successfully.")
    print("Press F5 to manually drop BKH. Auto-drop is ACTIVE.")
    
    # VK_F5 = 0x74
    VK_F5 = 0x74
    
    bk_death_processed = False
    
    while True:
        try:
            # 1. Check Hotkey
            if ctypes.windll.user32.GetAsyncKeyState(VK_F5) & 0x8000:
                drop_bkh(pm, base_ptr, item_addr)
                time.sleep(0.5) # simple debounce
                
            # 2. Check Auto-Drop
            is_bk_dead = check_event_flag(pm, flags_base, BK_DEATH_FLAG)
            
            # Reset if BK is somehow alive again (e.g., NG+ or new save)
            if not is_bk_dead:
                bk_death_processed = False
                
            if is_bk_dead and not bk_death_processed:
                has_bkh = check_bkh_in_inventory(pm, inventory_base)
                if not has_bkh:
                    print("Black Knight died but no BKH found. Dropping automatically...")
                    drop_bkh(pm, base_ptr, item_addr)
                bk_death_processed = True
                
        except Exception as e:
            print(f"Error in main loop: {e}")
            time.sleep(1)
            
        time.sleep(1/30.0)

if __name__ == "__main__":
    main()
