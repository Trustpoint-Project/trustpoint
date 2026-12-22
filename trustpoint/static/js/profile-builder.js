class CertificateProfileBuilder {
  constructor(editorElementId = 'json-editor', sidebarElementId = 'profile-builder-sidebar') {
    this.editor = document.getElementById(editorElementId);
    this.sidebar = document.getElementById(sidebarElementId);
    this.searchInput = document.getElementById('profile-builder-search');
    this.fieldsContainer = document.getElementById('profile-builder-fields');

    this.fieldCatalog = window.initializeFieldCatalog();
    this.allFields = this.flattenFieldCatalog();
    this.sidebarOpen = false;
    this.lastCredentialType = this.currentCredentialType();
    this.filteredFields = this.allFields.filter(field => this.fieldApplies(field, this.lastCredentialType));

    this.init();
  }

  flattenFieldCatalog() {
    const flattened = [];
    for (const [section, data] of Object.entries(this.fieldCatalog)) {
      for (const field of data.fields) {
        flattened.push({ ...field, section, sectionLabel: data.label, sectionIcon: data.icon });
      }
    }
    return flattened;
  }

  init() {
    document.addEventListener('keydown', (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        this.toggleSidebar();
      }
    });

    const closeBtn = this.sidebar?.querySelector('.tp-pb-close');
    if (closeBtn) closeBtn.addEventListener('click', () => this.closeSidebar());

    const triggerBtn = document.getElementById('profile-builder-trigger-btn');
    if (triggerBtn) {
      triggerBtn.addEventListener('click', (e) => {
        e.preventDefault();
        this.toggleSidebar();
      });
    }

    if (this.searchInput) {
      this.searchInput.addEventListener('input', (e) => this.filterFields(e.target.value));
      this.searchInput.addEventListener('keydown', (e) => {
        if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') e.preventDefault();
      });
    }

    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        const modal = document.querySelector('.profile-builder-modal');
        if (modal) modal.remove();
        else if (this.sidebarOpen) this.closeSidebar();
      }
    });

    this.editor?.addEventListener('input', () => {
      const credentialType = this.currentCredentialType();
      if (credentialType !== this.lastCredentialType) {
        this.lastCredentialType = credentialType;
        this.filterFields(this.searchInput ? this.searchInput.value : '');
      }
    });

    this.renderFields();
  }

  currentCredentialType() {
    try {
      const data = JSON.parse(this.editor ? this.editor.value : '');
      return data && typeof data === 'object' && data.credential_type ? data.credential_type : 'application';
    } catch (e) {
      return 'application';
    }
  }

  fieldApplies(field, credentialType) {
    return !Array.isArray(field.credentialTypes) || field.credentialTypes.includes(credentialType);
  }

  toggleSidebar() {
    this.sidebarOpen = !this.sidebarOpen;
    if (this.sidebar) {
      this.sidebar.classList.toggle('tp-pb-visible', this.sidebarOpen);
      if (this.sidebarOpen) {
        if (this.searchInput) this.searchInput.focus();
        document.body.style.overflow = 'hidden';
      } else {
        document.body.style.overflow = '';
      }
    }
  }

  closeSidebar() {
    if (this.sidebarOpen) this.toggleSidebar();
  }

  filterFields(query) {
    const credentialType = this.currentCredentialType();
    const available = this.allFields.filter(field => this.fieldApplies(field, credentialType));
    if (!query) {
      this.filteredFields = available;
    } else {
      const q = query.toLowerCase();
      this.filteredFields = available.filter(f =>
        f.name.toLowerCase().includes(q) ||
        f.fullPath.toLowerCase().includes(q) ||
        (f.description && f.description.toLowerCase().includes(q))
      );
    }
    this.renderFields();
  }

  renderFields() {
    if (!this.fieldsContainer) return;
    this.fieldsContainer.innerHTML = '';

    if (this.filteredFields.length === 0) {
      this.fieldsContainer.innerHTML = '<div class="tp-profile-empty">No fields found</div>';
      return;
    }

    const grouped = {};
    this.filteredFields.forEach(field => {
      const parts = field.fullPath.split('.');
      let isHiddenChild = false;
      if (parts.length > 1) {
        const parentPath = parts.slice(0, -1).join('.');
        const parentExists = this.filteredFields.some(f => f.fullPath === parentPath);
        if (parentExists) isHiddenChild = true;
      }
      if (isHiddenChild) return;

      if (!grouped[field.section]) grouped[field.section] = [];
      grouped[field.section].push(field);
    });

    Object.entries(grouped).forEach(([section, fields]) => {
      if (fields.length === 0) return;

      const sectionHeader = document.createElement('div');
      sectionHeader.className = 'profile-builder-section-header';
      sectionHeader.innerHTML = `
        <span class="profile-builder-section-icon">${fields[0].sectionIcon}</span>
        <span class="profile-builder-section-label">${fields[0].sectionLabel}</span>
      `;
      this.fieldsContainer.appendChild(sectionHeader);

      fields.forEach(field => {
        const btn = document.createElement('div');
        btn.className = 'profile-builder-field';
        btn.innerHTML = `
          <div class="profile-builder-field-info">
            <div class="profile-builder-field-name">${field.name}</div>
            <div class="profile-builder-field-path">${field.fullPath}</div>
          </div>
        `;
        btn.addEventListener('click', () => this.showValuePopup(field));
        this.fieldsContainer.appendChild(btn);
      });
    });
  }

  getValueAt(obj, pathStr) {
    if (!obj) return undefined;
    const path = pathStr.split('.');
    let current = obj;
    for (const key of path) {
      if (current === undefined || current === null) return undefined;
      current = current[key];
    }
    return current;
  }

  resolveFieldPath(json, field) {
    let val = this.getValueAt(json, field.fullPath);
    if (val !== undefined) return { value: val, path: field.fullPath };

    if (field.aliases && Array.isArray(field.aliases)) {
      for (const alias of field.aliases) {
        val = this.getValueAt(json, alias);
        if (val !== undefined) return { value: val, path: alias };
      }
    }
    return { value: undefined, path: field.fullPath };
  }

  mergeChildUpdate(existing, value, isMutable) {
    const base = (existing && typeof existing === 'object' && !Array.isArray(existing)) ? existing : {};
    const merged = { ...base, mutable: isMutable };
    if (isMutable) {
      delete merged.value;
      merged.default = value;
    } else {
      delete merged.default;
      merged.value = value;
    }
    return merged;
  }

  escapeHtml(str) {
    if (str === null || str === undefined) return '';
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#039;");
  }

  showValuePopup(field) {
    const existing = document.querySelector('.profile-builder-modal');
    if (existing) existing.remove();

    let currentJson = {};
    try { currentJson = JSON.parse(this.editor.value); } catch (e) {}

    const resolved = this.resolveFieldPath(currentJson, field);
    const existingData = resolved.value;
    const targetPath = resolved.path;

    let descriptionHtml = '';
    if (field.description) {
      descriptionHtml = `
        <div class="tp-profile-description">
          <strong>Description:</strong> ${this.escapeHtml(field.description)}
        </div>
      `;
    }

    let formContent = '';
    const isProfileProperty = field.valueType === 'profile_property';
    const credentialType = this.currentCredentialType();
    const childFields = this.allFields.filter(
      f => this.fieldApplies(f, credentialType) && f.fullPath.startsWith(field.fullPath + '.')
    );
    const hasChildren = childFields.length > 0;


    if (isProfileProperty) {
      let val = '';
      let req = false;
      let mut = false;

      if (existingData && typeof existingData === 'object' && !Array.isArray(existingData)) {
        if (existingData.value !== undefined) val = existingData.value;
        else if (existingData.default !== undefined) val = existingData.default;

        if (existingData.required === true) req = true;
        if (existingData.mutable === true) mut = true;
      } else if (existingData !== undefined && existingData !== null) {
        val = existingData;
      }

      formContent = `
        ${descriptionHtml}
        <div class="tp-profile-fields">
          <div class="pb-input-wrapper">
            <label>Value / Default</label>
            <input type="text" id="pp-value" class="pb-input-child"
                   data-path="${this.escapeHtml(targetPath)}"
                   value="${this.escapeHtml(val)}" placeholder="Value or Default...">
            <div class="pb-input-desc">The specific value for this field.</div>
          </div>
          <div class="tp-profile-flags">
            <label class="tp-profile-checkbox">
              <input type="checkbox" id="pp-mutable" ${mut ? 'checked' : ''}>
              <span class="tp-profile-label">Mutable</span>
            </label>
            <label class="tp-profile-checkbox">
              <input type="checkbox" id="pp-required" ${req ? 'checked' : ''}>
              <span class="tp-profile-label">Required</span>
            </label>
          </div>
        </div>`;
    }

    else if (hasChildren) {
      formContent = `${descriptionHtml}<div class="tp-profile-children">`;
      childFields.forEach(child => {
        const childResolved = this.resolveFieldPath(currentJson, child);
        const childVal = childResolved.value;
        const childPath = childResolved.path;

        let effectiveValue = childVal;
        let isMutable = false;

        if (childVal && typeof childVal === 'object' && !Array.isArray(childVal)) {
            if (childVal.value !== undefined) effectiveValue = childVal.value;
            else if (childVal.default !== undefined) effectiveValue = childVal.default;
            else effectiveValue = undefined;

            if (childVal.mutable === true) isMutable = true;
        }

        if (child.valueType === 'boolean') {
          const isChecked = effectiveValue === true ? 'checked' : '';
          formContent += `
            <div class="pb-checkbox-wrapper">
              <label>
                <input type="checkbox" class="pb-input-child"
                       data-path="${this.escapeHtml(childPath)}"
                       data-type="boolean" ${isChecked}>
                <span class="pb-checkbox-label">
                  <span class="pb-label-title">${this.escapeHtml(child.name)}</span>
                  <span class="pb-label-desc">${this.escapeHtml(child.description)}</span>
                </span>
              </label>
            </div>`;
        } else {
          let typeAttr = 'text';
          let placeholder = 'Value...';
          let valStr = '';
          let minAttr = '';

          if (child.valueType === 'list') {
             valStr = Array.isArray(effectiveValue) ? effectiveValue.join(', ') : '';
             placeholder = 'a, b, c';
          } else if (child.valueType === 'number') {
             typeAttr = 'number';
             minAttr = 'min="0"';
             valStr = (effectiveValue !== undefined && effectiveValue !== null) ? effectiveValue : '';
          } else {
             valStr = (effectiveValue !== undefined && effectiveValue !== null) ? effectiveValue : '';
          }

          const mutChecked = isMutable ? 'checked' : '';

          formContent += `
            <div class="pb-input-wrapper">
              <div class="tp-profile-child-heading">
                <label class="tp-profile-child-label">${this.escapeHtml(child.name)}</label>
                <label class="tp-profile-mutable">
                  <input type="checkbox" class="pb-child-mutable"
                         data-path="${this.escapeHtml(childPath)}" ${mutChecked}>
                  Mutable
                </label>
              </div>
              <input type="${typeAttr}" class="pb-input-child"
                     data-path="${this.escapeHtml(childPath)}"
                     data-type="${child.valueType}" ${minAttr}
                     value="${this.escapeHtml(valStr)}" placeholder="${placeholder}">
              <div class="pb-input-desc">${this.escapeHtml(child.description)}</div>
            </div>`;
        }
      });
      formContent += `</div>`;
    }

    else {
      const valStr = (existingData !== undefined && existingData !== null) ? existingData : '';
      const inputType = field.valueType === 'number' ? 'number' : 'text';
      let suggestions = '';

      if (field.valueType === 'enum' && field.options) {
          const selectedVal = (existingData !== undefined && existingData !== null) ? existingData : '';
          let enumControl;
          if (field.options.length <= 3) {
            const radiosHtml = field.options.map(o => `
              <label class="tp-profile-radio">
                <input type="radio" name="pb-enum-radio" value="${this.escapeHtml(o)}"
                       data-path="${this.escapeHtml(targetPath)}" data-type="enum"
                       ${o === selectedVal ? 'checked' : ''}>
                <span>${this.escapeHtml(o)}</span>
              </label>`).join('');
            const noneHtml = `
              <label class="tp-profile-radio-muted">
                <input type="radio" name="pb-enum-radio" value=""
                       data-path="${this.escapeHtml(targetPath)}" data-type="enum"
                       ${selectedVal === '' ? 'checked' : ''}>
                <span><em>none</em></span>
              </label>`;
            enumControl = `<div id="pb-single-input" data-path="${this.escapeHtml(targetPath)}" data-type="enum" class="tp-profile-radios">${noneHtml}${radiosHtml}</div>`;
          } else {
            const optionsHtml = ['', ...field.options].map(o =>
              `<option value="${this.escapeHtml(o)}" ${o === selectedVal ? 'selected' : ''}>${o === '' ? '-- select --' : this.escapeHtml(o)}</option>`
            ).join('');
            enumControl = `<select id="pb-single-input" data-path="${this.escapeHtml(targetPath)}" data-type="enum" class="pb-input-child">${optionsHtml}</select>`;
          }
          formContent = `
            ${descriptionHtml}
            <div class="pb-input-wrapper">
              <label>Value</label>
              ${enumControl}
            </div>`;
      } else if (field.fullPath.includes('reject_mods') || field.valueType === 'boolean') {
          const isChecked = existingData === true ? 'checked' : '';
          formContent = `
            ${descriptionHtml}
            <div class="pb-checkbox-wrapper">
              <label>
                <input type="checkbox" id="pb-single-input"
                       data-path="${this.escapeHtml(targetPath)}"
                       data-type="boolean" ${isChecked}>
                <span class="pb-checkbox-label">
                  <span class="pb-label-title">${this.escapeHtml(field.name)}</span>
                  <span class="pb-label-desc">${this.escapeHtml(field.description)}</span>
                </span>
              </label>
            </div>`;
      } else {
          if (field.suggestions) {
            suggestions = `<div class="pb-suggestions">` + field.suggestions.map(s =>
              `<button type="button" class="pb-suggestion-btn" data-val="${this.escapeHtml(s)}">${this.escapeHtml(s)}</button>`
            ).join('') + `</div>`;
          }

          let minAttr = (field.valueType === 'number') ? 'min="0"' : '';

          formContent = `
            ${descriptionHtml}
            <div class="pb-input-wrapper">
              <label>Value</label>
              ${suggestions}
              <input type="${inputType}" id="pb-single-input"
                     data-path="${this.escapeHtml(targetPath)}" ${minAttr}
                     value="${this.escapeHtml(valStr)}"
                     placeholder="${this.escapeHtml(field.expectedHint || '')}">
            </div>`;
      }
    }

    const modal = document.createElement('div');
    modal.className = 'profile-builder-modal';

    const contentDiv = document.createElement('div');
    contentDiv.className = 'profile-builder-modal-content';

    const headerDiv = document.createElement('div');
    headerDiv.className = 'profile-builder-modal-header';
    const titleH3 = document.createElement('h3');
    titleH3.textContent = field.name;
    const closeBtn = document.createElement('button');
    closeBtn.className = 'close-btn';
    closeBtn.innerHTML = '&times;';

    headerDiv.appendChild(titleH3);
    headerDiv.appendChild(closeBtn);

    const bodyDiv = document.createElement('div');
    bodyDiv.className = 'profile-builder-modal-body';
    bodyDiv.innerHTML = formContent;

    const footerDiv = document.createElement('div');
    footerDiv.className = 'profile-builder-modal-footer';
    const cancelBtn = document.createElement('button');
    cancelBtn.className = 'cancel-btn';
    cancelBtn.textContent = 'Cancel';
    const applyBtn = document.createElement('button');
    applyBtn.className = 'apply-btn';
    applyBtn.textContent = 'Insert';

    footerDiv.appendChild(cancelBtn);
    footerDiv.appendChild(applyBtn);

    contentDiv.appendChild(headerDiv);
    contentDiv.appendChild(bodyDiv);
    contentDiv.appendChild(footerDiv);
    modal.appendChild(contentDiv);

    document.body.appendChild(modal);

    const closeModal = () => modal.remove();
    closeBtn.addEventListener('click', closeModal);
    cancelBtn.addEventListener('click', closeModal);

    modal.querySelectorAll('.pb-suggestion-btn').forEach(b => {
      b.addEventListener('click', () => {
        modal.querySelector('#pb-single-input').value = b.dataset.val;
      });
    });

    applyBtn.addEventListener('click', () => {
      const updates = {};

      if (isProfileProperty) {
        const val = modal.querySelector('#pp-value').value;
        const req = modal.querySelector('#pp-required').checked;
        const mut = modal.querySelector('#pp-mutable').checked;
        const path = modal.querySelector('#pp-value').getAttribute('data-path');

        if (req || mut) {
          const obj = {};
          if (val) {
             if (mut) obj.default = val;
             else obj.value = val;
          }
          if (mut) obj.mutable = true;
          if (req) obj.required = true;
          updates[path] = obj;
        } else {
          if (val) {
             updates[path] = { value: val };
          } else {
             updates[path] = undefined;
          }
        }
      }
      else if (hasChildren) {
        modal.querySelectorAll('.pb-input-child').forEach(input => {
          const path = input.getAttribute('data-path');
          const type = input.getAttribute('data-type');
          const existing = this.getValueAt(currentJson, path);
          let val = null;

          if (type === 'boolean') {
            if (!input.checked) updates[path] = undefined; // Remove unchecked bools
            else if (existing && typeof existing === 'object' && !Array.isArray(existing)) {
              updates[path] = { ...existing, value: true };
            } else {
              updates[path] = true;
            }
          } else {
            if (type === 'list') {
                if (input.value.trim()) val = input.value.split(',').map(s => s.trim()).filter(Boolean);
            } else {
                if (input.value) val = type === 'number' ? Number(input.value) : input.value;
            }

            if (val !== null && val !== '') {
                const mutBox = modal.querySelector(`.pb-child-mutable[data-path="${path}"]`);
                const isMutable = mutBox ? mutBox.checked : false;

                updates[path] = this.mergeChildUpdate(existing, val, isMutable);
            } else {
                updates[path] = undefined;
            }
          }
        });
      }
      else {
        const input = modal.querySelector('#pb-single-input');
        const path = input.getAttribute('data-path');
        const type = input.getAttribute('data-type');

        if (type === 'boolean') {
            if (input.checked) updates[path] = true;
            else updates[path] = undefined;
        } else if (type === 'enum') {
            // input may be a <select> or a <div> wrapping radio buttons
            let raw;
            if (input.tagName === 'SELECT') {
                raw = input.value;
            } else {
                const checked = modal.querySelector('input[name="pb-enum-radio"]:checked');
                raw = checked ? checked.value : '';
            }
            updates[path] = raw === '' ? undefined : raw;
        } else {
            const raw = input.value;
            if (raw === '') {
                updates[path] = undefined;
            } else {
                const val = field.valueType === 'number' ? Number(raw) : raw;
                updates[path] = val;
            }
        }
      }

      this.batchUpdateJson(updates);
      closeModal();
    });
  }


  cleanEmptyObjects(obj) {
    if (typeof obj !== 'object' || obj === null) return obj;

    if (Array.isArray(obj)) {
        return obj
            .map(v => this.cleanEmptyObjects(v))
            .filter(v => v !== undefined && v !== null);
    }

    const newObj = {};
    let hasKeys = false;

    for (const [key, value] of Object.entries(obj)) {
        const cleaned = this.cleanEmptyObjects(value);
        if (cleaned !== undefined && cleaned !== null) {

            if (typeof cleaned === 'object' && !Array.isArray(cleaned) && Object.keys(cleaned).length === 0) {

               continue;
            }
            newObj[key] = cleaned;
            hasKeys = true;
        }
    }

    return hasKeys ? newObj : undefined;
  }

  batchUpdateJson(updates) {
    let json;
    try {
      json = JSON.parse(this.editor.value);
    } catch(e) {
      alert("Invalid JSON in editor. Cannot insert.");
      return;
    }

    try {
      for (const [pathStr, value] of Object.entries(updates)) {
          const keys = pathStr.split('.');
          let current = json;

          if (value === undefined) {

              for (let i = 0; i < keys.length - 1; i++) {
                  if (!current[keys[i]]) break;
                  current = current[keys[i]];
              }
              if (current) delete current[keys[keys.length - 1]];
          } else {
              // Insert Logic
              for (let i = 0; i < keys.length - 1; i++) {
                const key = keys[i];
                if (!current[key]) current[key] = {};
                current = current[key];
              }
              current[keys[keys.length - 1]] = value;
          }
      }


      const cleanedJson = this.cleanEmptyObjects(json) || {};

      this.editor.value = JSON.stringify(cleanedJson, null, 2);
      this.editor.dispatchEvent(new Event('input', { bubbles: true }));
    } catch (e) {
      alert("Invalid JSON in editor. Cannot insert.");
    }
  }
}

document.addEventListener('DOMContentLoaded', () => {
  if (document.getElementById('profile-builder-sidebar')) {
    window.profileBuilder = new CertificateProfileBuilder();
  }
});