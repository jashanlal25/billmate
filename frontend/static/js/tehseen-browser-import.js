(function(root){
  'use strict';

  // This function is stringified into a bookmarklet, so it must be self-contained.
  function exportTehseenOfferList(){
    function show(message){ window.alert(message); }
    function makeFile(sourceDocument){
      var body = sourceDocument.querySelector('#myTable');
      if(!body) return null;
      var rows = Array.from(body.querySelectorAll('tr.item'));
      if(!rows.length) return null;

      function escapeCell(value){
        return String(value || '').replace(/[&<>"]/g, function(ch){
          return ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[ch]);
        });
      }
      // Copy only cell text, not supplier-supplied scripts, styles or event handlers.
      var rowHtml = rows.map(function(row){
        var cells = Array.from(row.children).filter(function(cell){
          return cell.tagName === 'TD';
        });
        var values = cells.map(function(cell){
          var value = cell.querySelector('input,button,select,textarea')
            ? ''
            : (cell.innerText || cell.textContent || '').replace(/\s+/g, ' ').trim();
          return value;
        });
        // BillMate's existing production importer recognises the seven-cell
        // CASH layout and preserves the first-cell vendor code.
        if(values.length === 6) values.push('0');
        return '<tr class="item">' + values.map(function(value){
          return '<td>' + escapeCell(value) + '</td>';
        }).join('') + '</tr>';
      }).join('');

      var pageText = sourceDocument.body ? (sourceDocument.body.innerText || '') : '';
      var listMatch = pageText.match(/List\s*No\s*:?\s*([A-Za-z0-9+/_-]+)/i);
      var header = pageText.split(/\r?\n/).map(function(line){
        return line.trim();
      }).filter(Boolean).slice(0, 18).join(' | ').slice(0, 1400);
      var safeHeader = header.replace(/[&<>"]/g, function(ch){
        return ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[ch]);
      });
      var html = '<!doctype html><html><head><meta charset="utf-8"><title>OFFER LIST</title></head><body>' +
        '<div>' + safeHeader + '</div><table><tbody id="myTable">' + rowHtml +
        '</tbody></table></body></html>';
      var listNo = listMatch ? listMatch[1].replace(/[^A-Za-z0-9_-]/g, '_') : 'LIST';
      return new File([html], 'TEHSEEN_OFFER_' + listNo + '.HTM', {
        type: 'text/html',
        lastModified: Date.now()
      });
    }

    try{
      var sourceDocument = document;
      var file = makeFile(sourceDocument);
      if(!file){
        var frames = Array.from(document.querySelectorAll('iframe'));
        for(var i = 0; i < frames.length && !file; i++){
          try{
            if(frames[i].contentDocument) file = makeFile(frames[i].contentDocument);
          }catch(_){}
        }
      }
      if(!file){
        show('The medicine table is not visible on this page yet. Open the Tehseen “OfferList” page in Chrome, wait until the rows appear, then tap this bookmark again.');
        return;
      }

      function download(){
        var objectUrl = URL.createObjectURL(file);
        var link = document.createElement('a');
        link.href = objectUrl;
        link.download = file.name;
        document.body.appendChild(link);
        link.click();
        link.remove();
        setTimeout(function(){ URL.revokeObjectURL(objectUrl); }, 30000);
        show('Offer list saved. Open BillMate → Inventory → Import File and select ' + file.name + '.');
      }

      if(navigator.share && navigator.canShare){
        var shareData = {files:[file], title:'Tehseen offer list', text:'Import this offer list in BillMate'};
        if(navigator.canShare(shareData)){
          navigator.share(shareData).catch(function(error){
            if(!error || error.name !== 'AbortError') download();
          });
          return;
        }
      }
      download();
    }catch(error){
      show('Could not prepare the offer list: ' + (error && error.message ? error.message : 'unknown error'));
    }
  }

  function createBookmarklet(){
    return 'javascript:(' + exportTehseenOfferList.toString() + ')()';
  }

  async function copyTehseenBookmarklet(){
    var value = createBookmarklet();
    try{
      if(navigator.clipboard && navigator.clipboard.writeText){
        await navigator.clipboard.writeText(value);
      }else{
        var field = document.createElement('textarea');
        field.value = value;
        field.setAttribute('readonly', '');
        field.style.position = 'fixed';
        field.style.opacity = '0';
        document.body.appendChild(field);
        field.select();
        var copied = document.execCommand('copy');
        field.remove();
        if(!copied) throw new Error('Clipboard access is unavailable');
      }
      if(typeof root.toast === 'function') root.toast('Chrome helper copied. Follow the setup steps below.', false);
      else root.alert('Chrome helper copied. Follow the setup steps below.');
      return true;
    }catch(error){
      if(typeof root.toast === 'function') root.toast('Could not copy the helper. Try again in Chrome.', true);
      else root.alert('Could not copy the helper. Try again in Chrome.');
      return false;
    }
  }

  root.copyTehseenBookmarklet = copyTehseenBookmarklet;
  if(typeof module !== 'undefined' && module.exports){
    module.exports = {createBookmarklet:createBookmarklet};
  }
})(typeof window !== 'undefined' ? window : globalThis);
