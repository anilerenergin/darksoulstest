import time
import struct
import ctypes
import pymem
import pymem.pattern
import pymem.process
from pymem.exception import ProcessNotFound
import tkinter as tk
from tkinter import scrolledtext
import threading

# --- Constants & AOBs ---
BKH_ID = 1105000
BKH_CATEGORY = 0
BK_DEATH_FLAG = 11200816

# Regex patterns for pymem
BASE_PTR_AOB = b"\x48\x8B\x05....\x48\x85\xC0..\xF3\x0F\x58\x80\xAC\x00\x00\x00"
ITEM_ADDR_AOB = b"\x48\x89\x5C\x24\x18\x89\x54\x24\x10\x55\x56\x57\x41\x54\x41\x55\x41\x56\x41\x57\x48\x8D\x6C\x24\xF9"
INVENTORY_DATA_AOB = b"\x48\x8B\x05....\x48\x85\xC0..\xF3\x0F\x58\x80\xAC\x00\x00\x00"
FLAGS_AOB = b"\x48\x8B\x0D....\x99\x33\xC2\x45\x33\xC0\x2B\xC2\x8D\x50\xF6"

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
        "000": 00, "100": 01, "101": 02, "102": 03, "110": 04,
        "120": 05, "121": 06, "130": 07, "131": 08, "132": 09,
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
        self.geometry("450x350")
        self.resizable(False, False)
        
        # UI Elements
        self.status_var = tk.StringVar(value="Status: Stopped")
        self.status_label = tk.Label(self, textvariable=self.status_var, font=("Helvetica", 12, "bold"))
        self.status_label.pack(pady=10)
        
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
                self.log("Failed to find one or more signatures. Game version mismatch?")
                self.status_var.set("Status: Error")
                self.stop_dropper()
                return
                
            self.log("All signatures found successfully.")
            self.log("Press F5 to manually drop BKH. Auto-drop is ACTIVE.")
            self.status_var.set("Status: Active")
            
            VK_F5 = 0x74
            bk_death_processed = False
            
            while self.running:
                try:
                    # 1. Check Hotkey
                    if ctypes.windll.user32.GetAsyncKeyState(VK_F5) & 0x8000:
                        self.log("F5 pressed! Injecting BKH...")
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
