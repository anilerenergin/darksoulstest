import time
import struct
import ctypes
import pymem
import pymem.pattern
import pymem.process
from pymem.exception import ProcessNotFound
import tkinter as tk
from tkinter import scrolledtext
from tkinter import ttk
import threading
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

KEY_MAP = {
    "F1": 0x70, "F2": 0x71, "F3": 0x72, "F4": 0x73, "F5": 0x74, 
    "F6": 0x75, "F7": 0x76, "F8": 0x77, "F9": 0x78, "F10": 0x79, 
    "F11": 0x7A, "F12": 0x7B,
    "Numpad 0": 0x60, "Numpad 1": 0x61, "Numpad 2": 0x62, "Numpad 3": 0x63,
    "Numpad 4": 0x64, "Numpad 5": 0x65, "Numpad 6": 0x66, "Numpad 7": 0x67,
    "Numpad 8": 0x68, "Numpad 9": 0x69,
    "1": 0x31, "2": 0x32, "3": 0x33, "4": 0x34, "5": 0x35,
    "6": 0x36, "7": 0x37, "8": 0x38, "9": 0x39, "0": 0x30,
    "A": 0x41, "B": 0x42, "C": 0x43, "D": 0x44, "E": 0x45, "F": 0x46,
    "G": 0x47, "H": 0x48, "I": 0x49, "J": 0x4A, "K": 0x4B, "L": 0x4C,
    "M": 0x4D, "N": 0x4E, "O": 0x4F, "P": 0x50, "Q": 0x51, "R": 0x52,
    "S": 0x53, "T": 0x54, "U": 0x55, "V": 0x56, "W": 0x57, "X": 0x58,
    "Y": 0x59, "Z": 0x5A
}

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
        inv_addr = resolve_pointer_path(pm, inventory_base, [0, 0x10, 0x3B8])
        inv_data = pm.read_bytes(inv_addr, 2048 * 0x1C)
        
        for i in range(2048):
            offset = i * 0x1C
            category = struct.unpack("<I", inv_data[offset:offset+4])[0] >> 28
            item_id = struct.unpack("<I", inv_data[offset+4:offset+8])[0]
            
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
    pBasePtr_resolved = pm.read_ulonglong(base_ptr)
    pItemAddr_resolved = item_addr

    payload = bytearray(PAYLOAD_BYTES)
    payload[0x1:0x5] = struct.pack("<I", BKH_CATEGORY)
    payload[0x7:0xB] = struct.pack("<I", 1)
    payload[0xD:0x11] = struct.pack("<I", BKH_ID)
    payload[0x19:0x21] = struct.pack("<Q", pBasePtr_resolved)
    payload[0x46:0x4E] = struct.pack("<Q", pItemAddr_resolved)

    alloc_addr = pm.allocate(len(payload))
    pm.write_bytes(alloc_addr, bytes(payload), len(payload))
    pm.start_thread(alloc_addr)
    
    time.sleep(0.1)
    pm.free(alloc_addr)


class BkhApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Dark Souls Remastered - BKH Dropper")
        self.geometry("450x420")
        self.resizable(False, False)
        
        # UI Elements
        self.status_var = tk.StringVar(value="Status: Stopped")
        self.status_label = tk.Label(self, textvariable=self.status_var, font=("Helvetica", 12, "bold"))
        self.status_label.pack(pady=10)
        
        # Hotkey Selection
        hotkey_frame = tk.Frame(self)
        hotkey_frame.pack(pady=5)
        tk.Label(hotkey_frame, text="Manual Drop Hotkey:", font=("Helvetica", 10)).pack(side=tk.LEFT)
        self.hotkey_var = tk.StringVar(value="F5")
        self.hotkey_dropdown = ttk.Combobox(hotkey_frame, textvariable=self.hotkey_var, values=list(KEY_MAP.keys()), state="readonly", width=10)
        self.hotkey_dropdown.pack(side=tk.LEFT, padx=5)

        self.log_area = scrolledtext.ScrolledText(self, state='disabled', width=50, height=12, font=("Consolas", 9))
        self.log_area.pack(pady=10)
        
        btn_frame = tk.Frame(self)
        btn_frame.pack(pady=10)
        
        self.start_btn = tk.Button(btn_frame, text="Start", command=self.start_dropper, width=15, bg="#4CAF50", fg="white", font=("Helvetica", 10, "bold"))
        self.start_btn.pack(side=tk.LEFT, padx=20)
        
        self.stop_btn = tk.Button(btn_frame, text="Stop", command=self.stop_dropper, state=tk.DISABLED, width=15, bg="#f44336", fg="white", font=("Helvetica", 10, "bold"))
        self.stop_btn.pack(side=tk.RIGHT, padx=20)
        
        self.running = False
        self.thread = None

    def log(self, message):
        self.log_area.config(state='normal')
        self.log_area.insert(tk.END, message + "\n")
        self.log_area.see(tk.END)
        self.log_area.config(state='disabled')
        self.update_idletasks()

    def start_dropper(self):
        self.running = True
        self.start_btn.config(state=tk.DISABLED)
        self.stop_btn.config(state=tk.NORMAL)
        self.status_var.set("Status: Waiting for game...")
        
        self.log_area.config(state='normal')
        self.log_area.delete(1.0, tk.END)
        self.log_area.config(state='disabled')
        
        self.thread = threading.Thread(target=self.main_loop, daemon=True)
        self.thread.start()
        
    def stop_dropper(self):
        self.running = False
        self.start_btn.config(state=tk.NORMAL)
        self.stop_btn.config(state=tk.DISABLED)
        self.status_var.set("Status: Stopped")
        self.log("Stopped by user.")

    def main_loop(self):
        self.log("Waiting for Dark Souls Remastered...")
        pm = None
        while pm is None and self.running:
            try:
                pm = pymem.Pymem("DarkSoulsRemastered.exe")
            except ProcessNotFound:
                time.sleep(1)

        if not self.running:
            return

        self.status_var.set("Status: Connected")
        self.log("Connected to Dark Souls Remastered!")
        
        try:
            module = pymem.process.module_from_name(pm.process_handle, "DarkSoulsRemastered.exe")
            self.log("Scanning memory signatures...")
            base_ptr = get_relative_address(pm, module, BASE_PTR_AOB, 3, 7)
            item_addr = pymem.pattern.pattern_scan_module(pm.process_handle, module, ITEM_ADDR_AOB)
            inventory_base = get_relative_address(pm, module, INVENTORY_DATA_AOB, 3, 7)
            flags_base = get_relative_address(pm, module, FLAGS_AOB, 3, 7)
            
            if not all([base_ptr, item_addr, inventory_base, flags_base]):
                self.log("Failed to find one or more signatures.")
                if not base_ptr: self.log("- Base Pointer missing")
                if not item_addr: self.log("- Item Address missing")
                if not inventory_base: self.log("- Inventory Base missing")
                if not flags_base: self.log("- Flags Base missing")
                self.log("Game version mismatch? Try running as Admin.")
                self.status_var.set("Status: Error")
                self.stop_dropper()
                return
                
            self.log("All signatures found successfully.")
            self.log("Auto-drop is ACTIVE.")
            self.status_var.set("Status: Active")
            
            bk_death_processed = False
            
            while self.running:
                try:
                    # 1. Check Hotkey
                    vk_code = KEY_MAP.get(self.hotkey_var.get(), 0x74)
                    if ctypes.windll.user32.GetAsyncKeyState(vk_code) & 0x8000:
                        self.log(f"{self.hotkey_var.get()} pressed! Injecting BKH...")
                        drop_bkh(pm, base_ptr, item_addr)
                        time.sleep(0.5)
                        
                    # 2. Check Auto-Drop
                    is_bk_dead = check_event_flag(pm, flags_base, BK_DEATH_FLAG)
                    
                    if not is_bk_dead:
                        bk_death_processed = False
                        
                    if is_bk_dead and not bk_death_processed:
                        has_bkh = check_bkh_in_inventory(pm, inventory_base)
                        if not has_bkh:
                            self.log("Black Knight died but no BKH found. Auto-dropping...")
                            drop_bkh(pm, base_ptr, item_addr)
                        else:
                            self.log("Black Knight died, and BKH was found in inventory.")
                        bk_death_processed = True
                        
                except Exception as e:
                    self.log(f"Error in main loop: {e}")
                    time.sleep(1)
                    
                time.sleep(1/30.0)
                
        except Exception as e:
            if self.running:
                self.log(f"Fatal Error: {e}")
                self.status_var.set("Status: Error")
            
        # If we exited the loop and are still marked running, handle cleanup
        if self.running:
            self.stop_dropper()

if __name__ == "__main__":
    app = BkhApp()
    app.mainloop()
